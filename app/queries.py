"""
Catálogo de consultas de la aplicación. Cada consulta declara:
  * sus parámetros (widgets que la interfaz dibuja automáticamente),
  * `build(valores)` → parámetros de Solr (diccionario para /select),
  * `render` → cómo se muestran los resultados ('docs' | 'facets' | 'geo'),
  * `objetivo` → cómo apoya el objetivo del proyecto (se muestra en la interfaz y en la documentación).

No usa Streamlit: es lógica pura y se prueba con pytest (tests/test_queries.py).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Callable

from solr_client import (CAMPOS_TABLA, CAMPO_ESPACIAL, escapar_con_comodin, fecha_solr, fq_poligono, fq_radio, o_de,
                         quote, rango, y_de)

TODOS = "(todos)"
CAMPOS_CATEGORICOS = ["pais", "ciudad", "subdivision", "continente", "servicio", "proto", "host", "franja_horaria", "dia_semana", "mes"]
CAMPOS_ORDEN = ["ataques_por_ip", "datetime", "dpt", "accuracy_radius", "dist_km_discrepancia", "repeticiones", "hora", "n_algoritmos_anomalia"]
FL = ",".join(CAMPOS_TABLA)


@dataclass
class Param:
    name: str
    label: str
    kind: str                      # select | multiselect | text | int | float | date | tri | slider | polygon | point
    default: object = None
    options: object = None         # lista, o 'dyn:<campo>' (se llena con valores reales de Solr)
    min: float | None = None
    max: float | None = None
    help: str | None = None


@dataclass
class QuerySpec:
    key: str
    group: str                     # 'busqueda' | 'facets' | 'geo'
    title: str
    objetivo: str
    params: list[Param]
    build: Callable[[dict], dict]
    render: str = "docs"
    facet: dict = field(default_factory=dict)   # metadatos para mostrar facets (tipo, campos…)


def _base(v: dict, **extra) -> dict:
    p = {"q": "*:*", "rows": int(v.get("filas", 50)), "fl": FL}
    p.update(extra)
    return p


def _tri(valor):  # selector sí/no/cualquiera → True/False/None
    return {"sí": True, "no": False}.get(valor)


FILAS = Param("filas", "Filas a mostrar", "int", 50, min=1, max=1000)


# =====================================================================================================
# A. BÚSQUEDA Y FILTRADO (consultas convencionales)
# =====================================================================================================
def b_por_pais(v):
    fq = [f"servicio:{quote(v['servicio'])}"] if v.get("servicio") not in (None, TODOS) else []
    return _base(v, q=f"pais:{quote(v['pais'])}", fq=fq, sort="datetime desc")


def b_texto(v):
    t = (v.get("texto") or "").strip()
    return _base(v, q=t or "*:*", defType="edismax", qf="texto_busqueda", **{"q.op": "AND"})


def b_booleano(v):
    partes = [o_de("pais", v.get("paises", [])), o_de("servicio", v.get("servicios", []))]
    if v.get("excluir_proto") not in (None, TODOS):
        partes.append(f"NOT proto:{quote(v['excluir_proto'])}")
    if v.get("excluir_pais"):
        partes.append(f"NOT pais:{quote(v['excluir_pais'])}")
    q = y_de(*partes)
    if q.startswith("NOT "):
        q = "*:* AND " + q
    return _base(v, q=q or "*:*", sort="datetime desc")


def b_rango_num(v):
    lo, hi = v["puerto"]
    fq = [rango("dpt", lo, hi), rango("ataques_por_ip", v.get("min_ataques_ip") or None, None)]
    return _base(v, fq=fq, sort="ataques_por_ip desc")


def b_rango_fecha(v):
    h1, h2 = v["horas"]
    fq = [f"datetime:[{fecha_solr(v['desde'])} TO {fecha_solr(v['hasta'], True)}]", rango("hora", h1, h2)]
    return _base(v, fq=fq, sort="datetime asc")


def b_filtros(v):
    fq = []
    if v.get("continentes"):
        fq.append(o_de("continente", v["continentes"]))
    if v.get("proto") not in (None, TODOS):
        fq.append(f"proto:{quote(v['proto'])}")
    if v.get("franja") not in (None, TODOS):
        fq.append(f"franja_horaria:{quote(v['franja'])}")
    priv = _tri(v.get("privilegiado"))
    if priv is not None:
        fq.append(f"puerto_privilegiado:{str(priv).lower()}")
    return _base(v, fq=fq, sort="datetime desc")


def b_orden(v):
    fq = [f"servicio:{quote(v['servicio'])}"] if v.get("servicio") not in (None, TODOS) else []
    orden = f"{v['campo1']} {v['dir1']}, {v['campo2']} {v['dir2']}"
    return _base(v, fq=fq, sort=orden)


def b_anomalas(v):
    fq = [rango("n_algoritmos_anomalia", v["min_algoritmos"], 3)]
    if v.get("pais") not in (None, TODOS):
        fq.append(f"pais:{quote(v['pais'])}")
    return _base(v, fq=fq, sort="ataques_por_ip desc")


def b_calidad(v):
    partes = []
    if v.get("baja_precision"):
        partes.append("baja_precision_geo:true")
    if v.get("pais_distinto"):
        partes.append("pais_coincide:false")
    if v.get("ciudad_imputada"):
        partes.append("ciudad_imputada:true")
    return _base(v, q=" OR ".join(partes) or "*:*", sort="accuracy_radius desc")


def b_discrepancia(v):
    return _base(v, fq=[rango("dist_km_discrepancia", v["min_km"], None)], sort="dist_km_discrepancia desc")


def b_ip(v):
    t = (v.get("ip") or "").strip()
    if not t:
        return _base(v)
    q = f"src_ip:{escapar_con_comodin(t)}" if ("*" in t or "?" in t) else f"src_ip:{quote(t)}"
    return _base(v, q=q, sort="datetime asc")


# =====================================================================================================
# B. FACETS
# =====================================================================================================
def _fq_anom(v):
    return ["anomalia_consenso:true"] if v.get("solo_anomalas") else []


def b_facet_campo(v):
    campos = v["campos"]
    return {"q": "*:*", "rows": 0, "fq": _fq_anom(v), "facet": "true", "facet.field": campos,
            "facet.limit": int(v["limite"]), "facet.mincount": 1, "facet.sort": "count"}


def b_facet_rango_fecha(v):
    return {"q": "*:*", "rows": 0, "fq": _fq_anom(v), "facet": "true", "facet.range": "datetime",
            "facet.range.start": f"{fecha_solr(v['desde'])}", "facet.range.end": f"{fecha_solr(v['hasta'], True)}",
            "facet.range.gap": v["gap"], "facet.mincount": 0}


def b_facet_rango_num(v):
    return {"q": "*:*", "rows": 0, "fq": _fq_anom(v), "facet": "true", "facet.range": v["campo"],
            "facet.range.start": v["inicio"], "facet.range.end": v["fin"], "facet.range.gap": v["paso"], "facet.mincount": 0}


PRESETS_QUERY = {
    "Puertos privilegiados (<1024)": "dpt:[0 TO 1023]",
    "Ataques al servicio SSH": "servicio:SSH",
    "Ataques a bases de datos (MSSQL/MySQL)": "servicio:(MSSQL OR MySQL)",
    "Madrugada (00–05 h UTC)": "hora:[0 TO 5]",
    "IPs anómalas por consenso": "anomalia_consenso:true",
    "Geolocalización poco precisa (≥500 km)": "accuracy_radius:[500 TO *]",
    "País del honeypot ≠ país GeoLite2": "pais_coincide:false",
    "Ráfagas (≥100 eventos por IP)": "ataques_por_ip:[100 TO *]",
}


def b_facet_query(v):
    consultas = [f'{{!key={quote(n)}}}{PRESETS_QUERY[n]}' for n in v["presets"]]
    extra = (v.get("personalizada") or "").strip()
    if extra:
        consultas.append(f'{{!key={quote("Personalizada: " + extra)}}}{extra}')
    return {"q": "*:*", "rows": 0, "facet": "true", "facet.query": consultas}


def b_facet_anidado(v):
    jf = {"nivel1": {"type": "terms", "field": v["campo1"], "limit": int(v["limite1"]),
                     "facet": {"nivel2": {"type": "terms", "field": v["campo2"], "limit": int(v["limite2"])}}}}
    return {"q": "*:*", "rows": 0, "fq": _fq_anom(v), "json.facet": json.dumps(jf)}


def b_facet_stats(v):
    jf = {"grupos": {"type": "terms", "field": v["campo"], "limit": int(v["limite"]), "sort": "count desc",
                     "facet": {"promedio_ataques_ip": "avg(ataques_por_ip)", "min_ataques_ip": "min(ataques_por_ip)",
                               "max_ataques_ip": "max(ataques_por_ip)", "total_intentos": "sum(repeticiones)",
                               "ips_distintas": "unique(src_ip)", "promedio_radio_km": "avg(accuracy_radius)"}}}
    return {"q": "*:*", "rows": 0, "fq": _fq_anom(v), "json.facet": json.dumps(jf)}


# =====================================================================================================
# C. GEOESPACIAL
# =====================================================================================================
def _filtros_extra(v):
    fq = []
    if v.get("servicios"):
        fq.append(o_de("servicio", v["servicios"]))
    if v.get("solo_anomalas"):
        fq.append("anomalia_consenso:true")
    return fq


_FACETS_GEO = {"facet": "true", "facet.field": ["pais", "servicio"], "facet.limit": 10, "facet.mincount": 1}


def b_proximidad(v):
    lat, lon, km = float(v["lat"]), float(v["lon"]), float(v["radio_km"])
    p = _base({"filas": v["max_puntos"]}, fq=[fq_radio(lat, lon, km)] + _filtros_extra(v),
              sfield=CAMPO_ESPACIAL, pt=f"{lat:.6f},{lon:.6f}", sort="geodist() asc")
    p["fl"] = FL + ",dist:geodist()"
    p.update(_FACETS_GEO)
    return p


def b_poligono(v):
    p = _base({"filas": v["max_puntos"]}, fq=[fq_poligono(v["poligonos"])] + _filtros_extra(v), sort="ataques_por_ip desc")
    p.update(_FACETS_GEO)
    return p


def b_poligono_facets(v):
    jf = {"paises": {"type": "terms", "field": "pais", "limit": int(v["limite"]),
                     "facet": {"servicios": {"type": "terms", "field": "servicio", "limit": 5},
                               "promedio_ataques_ip": "avg(ataques_por_ip)", "ips_distintas": "unique(src_ip)",
                               "total_intentos": "sum(repeticiones)"}}}
    return {"q": "*:*", "rows": int(v["max_puntos"]), "fl": FL, "fq": [fq_poligono(v["poligonos"])] + _filtros_extra(v),
            "facet": "true", "facet.field": ["ciudad", "servicio", "franja_horaria"], "facet.limit": int(v["limite"]),
            "facet.mincount": 1, "facet.range": "hora", "facet.range.start": 0, "facet.range.end": 24, "facet.range.gap": 3,
            "json.facet": json.dumps(jf)}


MAX_PUNTOS = Param("max_puntos", "Máx. puntos a dibujar en el mapa", "int", 5000, min=100, max=20000,
                   help="El conteo total que muestra la aplicación es exacto (numFound); este límite solo afecta cuántos puntos se dibujan.")
SOLO_ANOM = Param("solo_anomalas", "Solo IPs anómalas (consenso ≥2 algoritmos)", "bool", False)
SERV_MULTI = Param("servicios", "Servicios (opcional)", "multiselect", [], options="dyn:servicio")

QUERIES: list[QuerySpec] = [
    # ---------------------------------------------------------------- búsqueda y filtrado
    QuerySpec("A1", "busqueda", "A1 · Ataques por país (campo categórico)",
              "Valor exacto sobre un campo categórico: permite ver qué hace una zona geográfica concreta.",
              [Param("pais", "País", "select", options="dyn:pais"), Param("servicio", "Servicio", "select", TODOS, options="dyn:servicio+todos"), FILAS], b_por_pais),
    QuerySpec("A2", "busqueda", "A2 · Búsqueda de texto libre",
              "Búsqueda tokenizada (edismax) sobre país, ciudad, servicio, continente e IP, p. ej. «moscow ssh».",
              [Param("texto", "Texto", "text", "china telnet"), FILAS], b_texto),
    QuerySpec("A3", "busqueda", "A3 · Operadores lógicos AND / OR / NOT",
              "(país₁ OR país₂) AND (servicio₁ OR servicio₂) AND NOT protocolo: aísla campañas dirigidas.",
              [Param("paises", "Países (OR)", "multiselect", [], options="dyn:pais"), Param("servicios", "Servicios (OR)", "multiselect", [], options="dyn:servicio"),
               Param("excluir_proto", "Excluir protocolo (NOT)", "select", TODOS, options="dyn:proto+todos"),
               Param("excluir_pais", "Excluir país (NOT)", "select", "", options="dyn:pais+vacio"), FILAS], b_booleano),
    QuerySpec("A4", "busqueda", "A4 · Rango numérico (puerto destino y volumen por IP)",
              "dpt:[a TO b] AND ataques_por_ip:[c TO *]: separa servicios del sistema de puertos altos e IPs de alto volumen.",
              [Param("puerto", "Puerto destino", "slider", (0, 1023), min=0, max=65535), Param("min_ataques_ip", "Mínimo de ataques por IP", "int", 1, min=0, max=1000000), FILAS], b_rango_num),
    QuerySpec("A5", "busqueda", "A5 · Rango temporal (fechas y horas)",
              "datetime:[desde TO hasta] AND hora:[h1 TO h2]: patrones temporales de la actividad maliciosa.",
              [Param("desde", "Desde", "date", "dyn:fecha_min"), Param("hasta", "Hasta", "date", "dyn:fecha_max"), Param("horas", "Horas UTC", "slider", (0, 23), min=0, max=23), FILAS], b_rango_fecha),
    QuerySpec("A6", "busqueda", "A6 · Combinación de condiciones con filtros (fq)",
              "Varios filtros independientes (se cachean por separado en Solr): continente, protocolo, franja horaria y puertos privilegiados.",
              [Param("continentes", "Continentes", "multiselect", [], options="dyn:continente"), Param("proto", "Protocolo", "select", TODOS, options="dyn:proto+todos"),
               Param("franja", "Franja horaria", "select", TODOS, options="dyn:franja_horaria+todos"), Param("privilegiado", "Puerto privilegiado (<1024)", "tri", "(cualquiera)"), FILAS], b_filtros),
    QuerySpec("A7", "busqueda", "A7 · Ordenamiento por varios atributos",
              "sort=campo1 dir1, campo2 dir2: ranking de las IPs más activas y, a igual volumen, las más recientes/antiguas.",
              [Param("servicio", "Servicio", "select", TODOS, options="dyn:servicio+todos"), Param("campo1", "Ordenar por (1)", "select", "ataques_por_ip", options=CAMPOS_ORDEN),
               Param("dir1", "Dirección 1", "select", "desc", options=["asc", "desc"]), Param("campo2", "Luego por (2)", "select", "datetime", options=CAMPOS_ORDEN),
               Param("dir2", "Dirección 2", "select", "asc", options=["asc", "desc"]), FILAS], b_orden),
    QuerySpec("A8", "busqueda", "A8 · IPs anómalas (resultado de los algoritmos de Spark)",
              "Usa las banderas de anomalía calculadas en el ETL: ¿qué eventos provienen de IPs que ≥N algoritmos marcaron como anómalas?",
              [Param("min_algoritmos", "Mínimo de algoritmos que coinciden", "slider", 2, min=1, max=3), Param("pais", "País", "select", TODOS, options="dyn:pais+todos"), FILAS], b_anomalas),
    QuerySpec("A9", "busqueda", "A9 · Calidad de la geolocalización",
              "Eventos con ubicación poco fiable (radio de precisión grande), país distinto entre fuentes o ciudad imputada: acota la confianza espacial.",
              [Param("baja_precision", "Baja precisión (accuracy_radius alto)", "bool", True), Param("pais_distinto", "País del honeypot ≠ GeoLite2", "bool", False),
               Param("ciudad_imputada", "Ciudad imputada ('Desconocida')", "bool", False), FILAS], b_calidad),
    QuerySpec("A10", "busqueda", "A10 · Discrepancia entre geolocalizaciones",
              "dist_km_discrepancia:[x TO *]: eventos donde honeypot y GeoLite2 ubican la IP en sitios distintos.",
              [Param("min_km", "Distancia mínima (km)", "int", 100, min=0, max=20000), FILAS], b_discrepancia),
    QuerySpec("A11", "busqueda", "A11 · Eventos de una IP (exacta o con comodín)",
              "src_ip:1.2.3.4 o src_ip:1.2.* : reconstruye la actividad de una IP o de un rango de red.",
              [Param("ip", "IP", "text", "1.2.*"), FILAS], b_ip),
    # ---------------------------------------------------------------- facets
    QuerySpec("F1", "facets", "F1 · Field facets (conteo por valor de un atributo)",
              "¿De qué países/ciudades/servicios proviene la mayor parte de los eventos?",
              [Param("campos", "Atributos", "multiselect", ["pais", "servicio"], options=CAMPOS_CATEGORICOS), Param("limite", "Top N por atributo", "int", 10, min=1, max=100), SOLO_ANOM],
              b_facet_campo, "facets", {"tipo": "field"}),
    QuerySpec("F2", "facets", "F2 · Range facets – tiempo",
              "¿Cómo evoluciona la actividad en el tiempo? Intervalos de fechas (día, semana, mes).",
              [Param("desde", "Desde", "date", "dyn:fecha_min"), Param("hasta", "Hasta", "date", "dyn:fecha_max"),
               Param("gap", "Tamaño del intervalo", "select", "+7DAYS", options=["+1DAY", "+7DAYS", "+1MONTH"]), SOLO_ANOM],
              b_facet_rango_fecha, "facets", {"tipo": "range", "campo": "datetime"}),
    QuerySpec("F3", "facets", "F3 · Range facets – numéricos",
              "Distribución de una variable numérica por intervalos (hora del día, precisión geográfica, puerto…).",
              [Param("campo", "Campo", "select", "hora", options=["hora", "accuracy_radius", "dpt", "ataques_por_ip"]), Param("inicio", "Inicio", "int", 0), Param("fin", "Fin", "int", 24),
               Param("paso", "Paso", "int", 2, min=1), SOLO_ANOM],
              b_facet_rango_num, "facets", {"tipo": "range_num"}),
    QuerySpec("F4", "facets", "F4 · Query facets (conteo por condición)",
              "Compara cuántos eventos cumplen condiciones de negocio distintas en una sola petición.",
              [Param("presets", "Condiciones", "multiselect", list(PRESETS_QUERY)[:5], options=list(PRESETS_QUERY)), Param("personalizada", "Condición propia (sintaxis Solr)", "text", "")],
              b_facet_query, "facets", {"tipo": "query"}),
    QuerySpec("F5", "facets", "F5 · Facets anidados (dos atributos)",
              "Distribución conjunta: p. ej. qué servicios ataca cada país (terms dentro de terms, JSON Facet API).",
              [Param("campo1", "Atributo nivel 1", "select", "pais", options=CAMPOS_CATEGORICOS), Param("limite1", "Top N nivel 1", "int", 8, min=1, max=50),
               Param("campo2", "Atributo nivel 2", "select", "servicio", options=CAMPOS_CATEGORICOS), Param("limite2", "Top N nivel 2", "int", 5, min=1, max=20), SOLO_ANOM],
              b_facet_anidado, "facets", {"tipo": "json_anidado"}),
    QuerySpec("F6", "facets", "F6 · Facets con funciones estadísticas",
              "Para cada categoría: promedio/mínimo/máximo de ataques por IP, suma de intentos, IPs distintas y radio promedio de precisión.",
              [Param("campo", "Agrupar por", "select", "pais", options=CAMPOS_CATEGORICOS), Param("limite", "Top N", "int", 10, min=1, max=50), SOLO_ANOM],
              b_facet_stats, "facets", {"tipo": "json_stats"}),
    # ---------------------------------------------------------------- geoespacial
    QuerySpec("G1", "geo", "G1 · Proximidad a un punto (radio)",
              "¿Cuánta actividad maliciosa se origina a ≤ R km de un punto? Usa {!geofilt} y ordena por distancia (geodist).",
              [Param("centro", "Centro", "point"), Param("radio_km", "Radio (km)", "int", 500, min=1, max=20000), SERV_MULTI, SOLO_ANOM, MAX_PUNTOS],
              b_proximidad, "geo", {"tipo": "radio"}),
    QuerySpec("G2", "geo", "G2 · Región dibujada (polígono)",
              "Dibuje un polígono de varios vértices: Solr devuelve solo los eventos dentro (Intersects(POLYGON(…)) sobre el campo RPT).",
              [Param("poligonos", "Polígono", "polygon"), SERV_MULTI, SOLO_ANOM, MAX_PUNTOS],
              b_poligono, "geo", {"tipo": "poligono"}),
    QuerySpec("G3", "geo", "G3 · Polígono + facets",
              "Combina el filtro por polígono con facets: ciudades, servicios, franja horaria, histograma por hora y estadísticas por país dentro de la región.",
              [Param("poligonos", "Polígono", "polygon"), Param("limite", "Top N", "int", 10, min=1, max=30), SERV_MULTI, SOLO_ANOM, MAX_PUNTOS],
              b_poligono_facets, "geo", {"tipo": "poligono_facets"}),
]
POR_CLAVE = {q.key: q for q in QUERIES}
GRUPOS = {"busqueda": "Búsqueda y filtros", "facets": "Facets", "geo": "Geoespacial"}
