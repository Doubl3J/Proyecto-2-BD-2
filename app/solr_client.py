"""
Cliente HTTP de Apache Solr + utilidades para construir consultas (texto, facets, geoespaciales)
y convertir las respuestas en DataFrames. No depende de Streamlit, así que se puede probar aislado.
"""
from __future__ import annotations

import os
import re
from typing import Iterable, Sequence

import pandas as pd
import requests

DEFAULT_URL = os.environ.get("SOLR_URL", "http://localhost:8983/solr")
DEFAULT_COLLECTION = os.environ.get("SOLR_COLLECTION", "honeypot")
CAMPO_ESPACIAL = "location"

CAMPOS_TABLA = ["datetime", "src_ip", "pais", "ciudad", "servicio", "proto", "dpt", "host", "accuracy_radius",
                "ataques_por_ip", "n_algoritmos_anomalia", "latitud", "longitud"]


class SolrError(RuntimeError):
    pass


# --------------------------------------------------------------------------------------- escape / sintaxis
def quote(valor: str) -> str:
    """Valor entre comillas para la sintaxis Lucene (escapa \\ y ")."""
    return '"' + str(valor).replace("\\", "\\\\").replace('"', '\\"') + '"'


_ESPECIALES = re.compile(r'([+\-&|!(){}\[\]^"~:\\/])')


def escapar_con_comodin(valor: str) -> str:
    """Escapa caracteres especiales de Lucene pero respeta los comodines * y ?  (para src_ip:1.2.*)."""
    return _ESPECIALES.sub(r"\\\1", str(valor))


def o_de(campo: str, valores: Iterable[str]) -> str:
    """(campo:"a" OR campo:"b")  – cadena vacía si no hay valores."""
    v = [quote(x) for x in valores]
    return "(" + " OR ".join(f"{campo}:{x}" for x in v) + ")" if v else ""


def y_de(*partes: str) -> str:
    return " AND ".join(p for p in partes if p)


def fecha_solr(d, fin_de_dia: bool = False) -> str:
    """date/datetime/str 'YYYY-MM-DD' → 'YYYY-MM-DDTHH:MM:SSZ'."""
    s = d.strftime("%Y-%m-%d") if hasattr(d, "strftime") else str(d)[:10]
    return f"{s}T23:59:59Z" if fin_de_dia else f"{s}T00:00:00Z"


def rango(campo: str, desde, hasta) -> str:
    """campo:[desde TO hasta]  (None → comodín *)."""
    return f"{campo}:[{'*' if desde is None else desde} TO {'*' if hasta is None else hasta}]"


# --------------------------------------------------------------------------------------- geometría
def normalizar_anillo(coords: Sequence[Sequence[float]]) -> list[tuple[float, float]]:
    """Valida y cierra un anillo de (lon, lat). Lanza ValueError si no es un polígono utilizable."""
    pts = [(float(c[0]), float(c[1])) for c in coords]
    if len(pts) >= 2 and pts[0] == pts[-1]:
        pts = pts[:-1]
    if len(pts) < 3:
        raise ValueError("Un polígono necesita al menos 3 vértices distintos.")
    for lon, lat in pts:
        if not (-180 <= lon <= 180 and -90 <= lat <= 90):
            raise ValueError(f"Vértice fuera de rango: lon={lon}, lat={lat}")
    area2 = sum(pts[i][0] * pts[(i + 1) % len(pts)][1] - pts[(i + 1) % len(pts)][0] * pts[i][1] for i in range(len(pts)))
    if abs(area2) < 1e-12:
        raise ValueError("El polígono está degenerado (área cero).")
    return pts + [pts[0]]


def wkt_poligonos(anillos: Sequence[Sequence[Sequence[float]]]) -> str:
    """Uno o varios anillos (lon, lat) → WKT POLYGON / MULTIPOLYGON (orden x=lon, y=lat, como exige WKT)."""
    if not anillos:
        raise ValueError("No hay polígonos.")
    norm = [normalizar_anillo(a) for a in anillos]
    textos = ["(" + ", ".join(f"{x:.6f} {y:.6f}" for x, y in a) + ")" for a in norm]
    if len(textos) == 1:
        return f"POLYGON({textos[0]})"
    return "MULTIPOLYGON(" + ", ".join(f"({t})" for t in textos) + ")"


def fq_poligono(anillos, campo: str = CAMPO_ESPACIAL) -> str:
    """Filtro espacial por polígono, ejecutado por Solr sobre el campo RPT.
    `distErrPct=0` pide precisión exacta en el borde del polígono."""
    return f'{campo}:"Intersects({wkt_poligonos(anillos)}) distErrPct=0"'


def fq_radio(lat: float, lon: float, km: float, campo: str = CAMPO_ESPACIAL) -> str:
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("Coordenadas del centro fuera de rango.")
    if km <= 0:
        raise ValueError("El radio debe ser positivo.")
    return f"{{!geofilt sfield={campo} pt={lat:.6f},{lon:.6f} d={km}}}"


def poligonos_desde_dibujos(dibujos: Sequence[dict] | None) -> list[list[list[float]]]:
    """GeoJSON de streamlit-folium (`all_drawings`) → lista de anillos exteriores [[lon, lat], …]."""
    anillos = []
    for d in dibujos or []:
        g = d.get("geometry", d)
        if g.get("type") == "Polygon" and g.get("coordinates"):
            anillos.append(g["coordinates"][0])
        elif g.get("type") == "MultiPolygon":
            anillos.extend(p[0] for p in g["coordinates"])
    return anillos


def anillo_desde_texto(texto: str) -> list[list[float]]:
    """Texto con un vértice 'lat, lon' por línea → anillo [[lon, lat], …] (entrada manual alternativa al mapa)."""
    pts = []
    for linea in texto.strip().splitlines():
        if not linea.strip():
            continue
        partes = re.split(r"[,;\s]+", linea.strip())
        if len(partes) < 2:
            raise ValueError(f"Línea inválida: '{linea}' (use 'lat, lon').")
        pts.append([float(partes[1]), float(partes[0])])
    return pts


# --------------------------------------------------------------------------------------- cliente
class SolrClient:
    def __init__(self, url: str = DEFAULT_URL, collection: str = DEFAULT_COLLECTION, timeout: int = 60):
        self.url, self.collection, self.timeout = url.rstrip("/"), collection, timeout
        self.base = f"{self.url}/{collection}"
        self.session = requests.Session()
        self.ultima: dict | None = None   # última petición (para mostrarla en la interfaz)

    def select(self, params: dict) -> dict:
        """Ejecuta /select. Se usa POST (application/x-www-form-urlencoded) porque un polígono con muchos
        vértices puede superar el límite de longitud de una URL GET."""
        p = {"wt": "json", "json.nl": "map", **params}
        self.ultima = {"url": f"{self.base}/select", "params": p}
        try:
            r = self.session.post(f"{self.base}/select", data=p, timeout=self.timeout)
        except requests.RequestException as e:
            raise SolrError(f"No se pudo conectar con Solr en {self.base}: {e}") from e
        if r.status_code != 200:
            try:
                msg = r.json().get("error", {}).get("msg", r.text)
            except ValueError:
                msg = r.text
            raise SolrError(f"Solr respondió {r.status_code}: {msg[:600]}")
        return r.json()

    def ping(self) -> bool:
        try:
            return self.session.get(f"{self.base}/admin/ping", timeout=4).status_code == 200
        except requests.RequestException:
            return False

    def total(self) -> int:
        return self.select({"q": "*:*", "rows": 0})["response"]["numFound"]

    def valores(self, campo: str, limite: int = 200) -> list[str]:
        """Valores distintos de un campo categórico (para llenar los menús)."""
        r = self.select({"q": "*:*", "rows": 0, "facet": "true", "facet.field": campo, "facet.limit": limite, "facet.mincount": 1})
        return list(r["facet_counts"]["facet_fields"][campo].keys())

    def rango_fechas(self) -> tuple[str, str]:
        r = self.select({"q": "*:*", "rows": 0, "stats": "true", "stats.field": "datetime"})
        s = r["stats"]["stats_fields"]["datetime"]
        return s["min"][:10], s["max"][:10]

    def heatmap(self, fq: Sequence[str] = (), nivel: int | None = None) -> pd.DataFrame:
        """Mapa de densidad calculado por Solr (facet.heatmap) sobre el campo espacial: lat, lon, n."""
        p = {"q": "*:*", "rows": 0, "facet": "true", "facet.heatmap": CAMPO_ESPACIAL,
             "facet.heatmap.geom": '["-180 -90" TO "180 90"]', "facet.heatmap.format": "ints2D"}
        if nivel:
            p["facet.heatmap.gridLevel"] = nivel
        if fq:
            p["fq"] = list(fq)
        hm = self.select(p)["facet_counts"]["facet_heatmaps"][CAMPO_ESPACIAL]
        return parsear_heatmap(hm)


# --------------------------------------------------------------------------------------- respuestas → DataFrame
def a_dict(x) -> dict:
    """Solr puede devolver mapas como lista plana [k1, v1, k2, v2, …] (json.nl=flat); lo normaliza."""
    if isinstance(x, dict):
        return x
    return {x[i]: x[i + 1] for i in range(0, len(x), 2)}


def parsear_heatmap(hm) -> pd.DataFrame:
    hm = a_dict(hm)
    filas = hm["counts_ints2D"] or []
    cols, rows = hm["columns"], hm["rows"]
    dx, dy = (hm["maxX"] - hm["minX"]) / cols, (hm["maxY"] - hm["minY"]) / rows
    out = []
    for r, fila in enumerate(filas):          # la fila 0 es la del norte (maxY)
        if not fila:
            continue
        for c, n in enumerate(fila):
            if n:
                out.append((hm["maxY"] - (r + 0.5) * dy, hm["minX"] + (c + 0.5) * dx, n))
    return pd.DataFrame(out, columns=["lat", "lon", "n"])


def docs_a_df(resp: dict) -> pd.DataFrame:
    return pd.DataFrame(resp["response"]["docs"])


def facet_field_a_df(resp: dict, campo: str) -> pd.DataFrame:
    d = a_dict(resp["facet_counts"]["facet_fields"][campo])
    return pd.DataFrame({campo: list(d.keys()), "conteo": list(d.values())})


def facet_range_a_df(resp: dict, campo: str) -> pd.DataFrame:
    r = a_dict(resp["facet_counts"]["facet_ranges"][campo])
    d = a_dict(r["counts"])
    return pd.DataFrame({"inicio_intervalo": list(d.keys()), "conteo": list(d.values())})


def facet_query_a_df(resp: dict) -> pd.DataFrame:
    d = a_dict(resp["facet_counts"]["facet_queries"])
    return pd.DataFrame({"condición": list(d.keys()), "conteo": list(d.values())})


def json_facet_a_df(facets: dict, nombre: str, niveles: Sequence[str]) -> pd.DataFrame:
    """Aplana un JSON Facet (terms anidados + estadísticas) a una fila por bucket hoja:
    una columna por nivel (`niveles`), `conteo` y las estadísticas calculadas (avg, max, sum, unique…)."""
    filas: list[dict] = []

    def recorrer(nodo: dict, nivel: int, prefijo: dict):
        for b in nodo.get("buckets", []):
            fila = {**prefijo, niveles[nivel]: b["val"]}
            subs = [v for v in b.values() if isinstance(v, dict) and "buckets" in v]
            if subs:
                for sub in subs:
                    recorrer(sub, nivel + 1, fila)
            else:
                esc = {k: v for k, v in b.items() if k != "val" and not isinstance(v, dict)}
                esc["conteo"] = esc.pop("count", None)
                filas.append({**fila, **esc})

    recorrer(facets[nombre], 0, {})
    return pd.DataFrame(filas)
