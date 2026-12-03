from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path

import folium
import pandas as pd
import streamlit as st
from folium.plugins import Draw, FastMarkerCluster, HeatMap, MarkerCluster
from streamlit_folium import st_folium

sys.path.insert(0, str(Path(__file__).resolve().parent))
from queries import GRUPOS, POR_CLAVE, QUERIES, TODOS, Param, QuerySpec
from solr_client import (
    DEFAULT_COLLECTION,
    DEFAULT_URL,
    SolrClient,
    SolrError,
    anillo_desde_texto,
    docs_a_df,
    facet_field_a_df,
    facet_query_a_df,
    facet_range_a_df,
    json_facet_a_df,
    poligonos_desde_dibujos,
)

st.set_page_config(page_title="Honeypot · Consultas Solr", page_icon="🛰️", layout="wide")

with st.sidebar:
    st.title("Ataques geolocalizados")
    st.caption("Honeypot + GeoLite2 · Apache Solr")
    url = st.text_input("URL de Solr", DEFAULT_URL)
    coleccion = st.text_input("Colección / core", DEFAULT_COLLECTION)


@st.cache_resource
def obtener_cliente(url_: str, col_: str) -> SolrClient:
    return SolrClient(url_, col_)


cliente = obtener_cliente(url, coleccion)


@st.cache_data(ttl=600, show_spinner="Leyendo valores de Solr…")
def cargar_opciones(url_: str, col_: str) -> dict | None:
    c = SolrClient(url_, col_)
    try:
        ops = {campo: c.valores(campo) for campo in ["pais", "servicio", "proto", "continente", "host", "franja_horaria"]}
        ops["fecha_min"], ops["fecha_max"] = c.rango_fechas()
        ops["total"] = c.total()
        return ops
    except Exception as e:
        return {"error": str(e)}


opciones = cargar_opciones(url, coleccion)
with st.sidebar:
    if not opciones or "error" in opciones:
        st.error("Sin conexión con Solr o colección vacía.")
        st.code((opciones or {}).get("error", ""), language="text")
        st.info("Levante Solr con `docker compose up -d --build`, configure el esquema (`python solr/setup_solr.py`) e indexe (`python solr/index_solr.py`).")
        st.stop()
    st.success(f"Conectado · {opciones['total']:,} documentos")
    pagina = st.radio("Sección", ["Mapa general"] + list(GRUPOS.values()) + ["Acerca de"], label_visibility="collapsed")
    if st.button("Recargar valores de los menús"):
        cargar_opciones.clear()
        st.rerun()


def valores_menu(p: Param) -> list:
    o = p.options
    if isinstance(o, str) and o.startswith("dyn:"):
        campo, _, extra = o[4:].partition("+")
        vals = list(opciones.get(campo, []))
        return ([TODOS] if extra == "todos" else [""] if extra == "vacio" else []) + vals
    return list(o or [])


def dibujar_param(p: Param, key: str):
    k = f"{key}_{p.name}"
    if p.kind == "select":
        ops = valores_menu(p)
        idx = ops.index(p.default) if p.default in ops else 0
        return st.selectbox(p.label, ops, index=idx, key=k, help=p.help)
    if p.kind == "multiselect":
        ops = valores_menu(p)
        return st.multiselect(p.label, ops, default=[d for d in (p.default or []) if d in ops], key=k, help=p.help)
    if p.kind == "text":
        return st.text_input(p.label, p.default or "", key=k, help=p.help)
    if p.kind == "int":
        return int(
            st.number_input(
                p.label,
                value=int(p.default or 0),
                min_value=int(p.min) if p.min is not None else None,
                max_value=int(p.max) if p.max is not None else None,
                step=1,
                key=k,
                help=p.help,
            )
        )
    if p.kind == "slider":
        return st.slider(p.label, int(p.min), int(p.max), p.default, key=k, help=p.help)
    if p.kind == "date":
        d = p.default
        if isinstance(d, str) and d.startswith("dyn:"):
            d = opciones[d[4:]]
        return st.date_input(p.label, dt.date.fromisoformat(str(d)[:10]), key=k)
    if p.kind == "bool":
        return st.checkbox(p.label, value=bool(p.default), key=k, help=p.help)
    if p.kind == "tri":
        return st.selectbox(p.label, ["(cualquiera)", "sí", "no"], key=k)
    raise ValueError(p.kind)


def mostrar_peticion(cliente_: SolrClient):
    with st.expander("Petición enviada a Apache Solr"):
        u = cliente_.ultima
        if u:
            st.caption(f"POST {u['url']}")
            st.code(json.dumps(u["params"], indent=2, ensure_ascii=False, default=str), language="json")


def mapa_base(centro=(20.0, 10.0), zoom=2) -> folium.Map:
    m = folium.Map(
        location=list(centro),
        zoom_start=zoom,
        min_zoom=2,
        max_bounds=True,
        tiles=None,
        control_scale=True,
        prefer_canvas=True,
    )
    folium.TileLayer("OpenStreetMap", no_wrap=True).add_to(m)
    return m


def agregar_puntos(m: folium.Map, df: pd.DataFrame):
    if df.empty or "latitud" not in df or "longitud" not in df:
        return
    d = df.dropna(subset=["latitud", "longitud"])
    if len(d) <= 1500:
        mc = MarkerCluster().add_to(m)
        for r in d.itertuples():
            txt = f"<b>{getattr(r, 'src_ip', '')}</b><br>{getattr(r, 'ciudad', '')}, {getattr(r, 'pais', '')}<br>{getattr(r, 'servicio', '')} · {getattr(r, 'datetime', '')}"
            folium.Marker([r.latitud, r.longitud], popup=folium.Popup(txt, max_width=260)).add_to(mc)
    else:
        FastMarkerCluster(d[["latitud", "longitud"]].values.tolist()).add_to(m)
    m.fit_bounds([[d.latitud.min(), d.longitud.min()], [d.latitud.max(), d.longitud.max()]])


@st.cache_data(ttl=900, show_spinner="Calculando densidad en Solr (facet.heatmap)…")
def densidad(url_: str, col_: str) -> pd.DataFrame:
    try:
        return SolrClient(url_, col_).heatmap(nivel=3)
    except Exception:
        return pd.DataFrame(columns=["lat", "lon", "n"])


def capa_densidad(m: folium.Map):
    hm = densidad(url, coleccion)
    if not hm.empty:
        HeatMap(hm[["lat", "lon", "n"]].values.tolist(), radius=14, blur=16, max_zoom=6, min_opacity=0.25).add_to(m)


def ejecutar(spec: QuerySpec, valores: dict):
    try:
        params = spec.build(valores)
        resp = cliente.select(params)
        st.session_state[f"res_{spec.key}"] = {"resp": resp, "valores": valores, "peticion": cliente.ultima}
    except (SolrError, ValueError) as e:
        st.session_state.pop(f"res_{spec.key}", None)
        st.error(f"No se pudo ejecutar la consulta: {e}")


def recuperar(spec: QuerySpec):
    r = st.session_state.get(f"res_{spec.key}")
    if r:
        cliente.ultima = r["peticion"]
    return r


def mostrar_docs(r: dict):
    resp = r["resp"]
    n = resp["response"]["numFound"]
    c1, c2, c3 = st.columns(3)
    c1.metric("Registros que cumplen la consulta", f"{n:,}")
    c2.metric("Filas mostradas", f"{len(resp['response']['docs']):,}")
    c3.metric("Tiempo de Solr (QTime)", f"{resp['responseHeader']['QTime']} ms")
    df = docs_a_df(resp)
    if df.empty:
        st.info("Sin resultados.")
        return
    st.dataframe(df, use_container_width=True, hide_index=True)
    st.download_button("⬇️ Descargar CSV", df.to_csv(index=False).encode("utf-8"), "resultado.csv", "text/csv")
    if {"latitud", "longitud"} <= set(df.columns) and st.checkbox("Ver los resultados en el mapa", key=f"map_{id(resp)}"):
        m = mapa_base()
        agregar_puntos(m, df)
        st_folium(m, height=420, use_container_width=True, returned_objects=[], key=f"mapa_res_{id(resp)}")


def graficar(df: pd.DataFrame, indice: str, valor: str = "conteo", titulo: str | None = None):
    if titulo:
        st.markdown(f"**{titulo}**")
    c1, c2 = st.columns([1, 1.4])
    c1.dataframe(df, use_container_width=True, hide_index=True)
    c2.bar_chart(df.set_index(indice)[valor])


def mostrar_facets(spec: QuerySpec, r: dict):
    resp, v = r["resp"], r["valores"]
    st.metric("Eventos considerados", f"{resp['response']['numFound']:,}")
    tipo = spec.facet["tipo"]
    if tipo == "field":
        for campo in v["campos"]:
            graficar(facet_field_a_df(resp, campo), campo, titulo=f"Field facet · {campo}")
    elif tipo in ("range", "range_num"):
        campo = spec.facet.get("campo") or v["campo"]
        graficar(facet_range_a_df(resp, campo), "inicio_intervalo", titulo=f"Range facet · {campo}")
    elif tipo == "query":
        graficar(facet_query_a_df(resp), "condición", titulo="Query facets")
    elif tipo == "json_anidado":
        df = json_facet_a_df(resp["facets"], "nivel1", [v["campo1"], v["campo2"]])
        if df.empty:
            st.info("Sin datos.")
            return
        piv = df.pivot_table(index=v["campo1"], columns=v["campo2"], values="conteo", aggfunc="sum", fill_value=0)
        st.markdown(f"**Facets anidados · {v['campo1']} → {v['campo2']}**")
        st.dataframe(piv.style.background_gradient(cmap="Blues", axis=None), use_container_width=True)
        st.bar_chart(piv)
    elif tipo == "json_stats":
        df = json_facet_a_df(resp["facets"], "grupos", [v["campo"]])
        st.markdown(f"**Facets con estadísticas · por {v['campo']}**")
        st.dataframe(df.round(2), use_container_width=True, hide_index=True)
        if not df.empty:
            st.bar_chart(df.set_index(v["campo"])[["promedio_ataques_ip", "max_ataques_ip"]])


def tablas_facets_geo(resp: dict):
    ff = resp.get("facet_counts", {}).get("facet_fields", {})
    cols = st.columns(max(1, len(ff)))
    for col, campo in zip(cols, ff):
        with col:
            graficar(facet_field_a_df(resp, campo), campo, titulo=f"Top {campo}")


def dibujar_poligonos(key: str, reutilizar: str | None = None):
    if reutilizar and st.session_state.get(reutilizar) and st.checkbox("Reutilizar el polígono dibujado en G2", True, key=f"{key}_reuse"):
        return st.session_state[reutilizar]
    st.caption(
        "Use el icono de polígono ⬠ (barra izquierda del mapa), haga clic para colocar cada vértice y cierre haciendo clic en el primero. "
        "El mapa muestra la densidad de eventos calculada por Solr."
    )
    m = mapa_base()
    capa_densidad(m)
    Draw(
        export=False,
        position="topleft",
        draw_options={
            "polyline": False,
            "circle": False,
            "marker": False,
            "circlemarker": False,
            "rectangle": True,
            "polygon": {"allowIntersection": False, "showArea": False},
        },
        edit_options={"edit": True, "remove": True},
    ).add_to(m)
    salida = st_folium(m, height=520, use_container_width=True, key=f"dibujo_{key}", returned_objects=["all_drawings"])
    anillos = poligonos_desde_dibujos((salida or {}).get("all_drawings"))
    with st.expander("…o escriba los vértices manualmente (lat, lon por línea)"):
        txt = st.text_area("Vértices", "", key=f"{key}_txt", height=110, placeholder="35.0, 100.0\n35.0, 120.0\n20.0, 120.0\n20.0, 100.0")
        if txt.strip():
            try:
                anillos = [anillo_desde_texto(txt)]
            except ValueError as e:
                st.error(str(e))
    if anillos:
        st.success(f"{len(anillos)} polígono(s) · vértices: {', '.join(str(len(a)) for a in anillos)}")
    else:
        st.info("Dibuje una región en el mapa para habilitar la consulta.")
    return anillos


def vista_geo(spec: QuerySpec):
    k = spec.key
    valores: dict = {}
    tipo = spec.facet["tipo"]

    if tipo == "radio":
        st.session_state.setdefault("g1_lat", 29.56)
        st.session_state.setdefault("g1_lon", 106.55)
        lat, lon = st.session_state["g1_lat"], st.session_state["g1_lon"]
        km = st.session_state.get("G1_radio_km", 500)
        m = mapa_base((lat, lon), 4)
        capa_densidad(m)
        folium.Marker([lat, lon], tooltip="Centro").add_to(m)
        folium.Circle([lat, lon], radius=km * 1000, color="#d62728", fill=True, fill_opacity=0.08).add_to(m)
        st.caption("Haga clic en el mapa para elegir el centro (o escriba las coordenadas).")
        salida = st_folium(m, height=420, use_container_width=True, key="mapa_centro", returned_objects=["last_clicked"])
        click = (salida or {}).get("last_clicked")
        if click:
            n_lat, n_lon = round(click["lat"], 5), round(click["lng"], 5)
            coord_id = f"{n_lat},{n_lon}"
            if coord_id != st.session_state.get("g1_click_aplicado") and (n_lat != lat or n_lon != lon):
                st.session_state["g1_click_aplicado"] = coord_id
                st.session_state["g1_lat"] = n_lat
                st.session_state["g1_lon"] = n_lon
                st.rerun()
        c1, c2 = st.columns(2)
        valores["lat"] = c1.number_input("Latitud", min_value=-90.0, max_value=90.0, format="%.5f", key="g1_lat")
        valores["lon"] = c2.number_input("Longitud", min_value=-180.0, max_value=180.0, format="%.5f", key="g1_lon")
    else:
        anillos = dibujar_poligonos(k, "poligono_G2" if k == "G3" else None)
        valores["poligonos"] = anillos
        if k == "G2" and anillos:
            st.session_state["poligono_G2"] = anillos
    for p in spec.params:
        if p.kind in ("point", "polygon"):
            continue
        valores[p.name] = dibujar_param(p, k)

    if st.button("▶ Ejecutar consulta espacial", type="primary", key=f"run_{k}"):
        if tipo != "radio" and not valores["poligonos"]:
            st.warning("Primero dibuje un polígono.")
        else:
            ejecutar(spec, valores)

    r = recuperar(spec)
    if not r:
        return
    resp, v = r["resp"], r["valores"]
    docs = docs_a_df(resp)
    n = resp["response"]["numFound"]
    c1, c2, c3 = st.columns(3)
    c1.metric("Total de registros encontrados" + (" dentro del polígono" if tipo != "radio" else " en el radio"), f"{n:,}")
    c2.metric("Puntos dibujados", f"{len(docs):,}")
    c3.metric("Tiempo de Solr", f"{resp['responseHeader']['QTime']} ms")
    if n > len(docs):
        st.caption(f"El conteo es exacto ({n:,}); en el mapa se dibujan {len(docs):,} (límite configurable).")

    st.markdown("**Resultado: solo los puntos que cumplen el filtro espacial**")
    centro = (v["lat"], v["lon"]) if tipo == "radio" else (20, 10)
    m = mapa_base(centro, 3)
    if tipo == "radio":
        folium.Circle(centro, radius=v["radio_km"] * 1000, color="#d62728", fill=True, fill_opacity=0.05).add_to(m)
    else:
        for a in v["poligonos"]:
            folium.Polygon([(la, lo) for lo, la in a], color="#d62728", weight=2, fill=True, fill_opacity=0.07).add_to(m)
    agregar_puntos(m, docs)
    st_folium(m, height=480, use_container_width=True, returned_objects=[], key=f"resultado_{k}")

    if tipo == "poligono_facets":
        tablas_facets_geo(resp)
        rr = resp["facet_counts"].get("facet_ranges", {}).get("hora")
        if rr:
            graficar(facet_range_a_df(resp, "hora"), "inicio_intervalo", titulo="Range facet · hora del día (UTC)")
        if "facets" in resp and "paises" in resp["facets"]:
            df = json_facet_a_df(resp["facets"], "paises", ["pais", "servicio"])
            st.markdown("**Facets anidados con estadísticas dentro del polígono** (país → servicios; promedio de ataques por IP, IPs distintas, total de intentos)")
            st.dataframe(df.round(2), use_container_width=True, hide_index=True)
    else:
        tablas_facets_geo(resp)
    if not docs.empty:
        with st.expander("Ver registros (tabla)"):
            st.dataframe(docs, use_container_width=True, hide_index=True)
    mostrar_peticion(cliente)


def pagina_consultas(grupo: str):
    specs = [q for q in QUERIES if q.group == grupo]
    spec = POR_CLAVE[st.selectbox("Consulta", [q.key for q in specs], format_func=lambda x: POR_CLAVE[x].title)]
    st.subheader(spec.title)
    st.markdown(f"**Utilidad para el objetivo del proyecto:** {spec.objetivo}")
    if grupo == "geo":
        vista_geo(spec)
        return
    with st.form(f"form_{spec.key}"):
        cols = st.columns(2)
        valores = {}
        for i, p in enumerate(spec.params):
            with cols[i % 2]:
                valores[p.name] = dibujar_param(p, spec.key)
        enviado = st.form_submit_button("▶ Ejecutar consulta", type="primary")
    if enviado:
        ejecutar(spec, valores)
    r = recuperar(spec)
    if r:
        (mostrar_docs if spec.render == "docs" else lambda rr: mostrar_facets(spec, rr))(r)
        mostrar_peticion(cliente)


def pagina_mapa_general():
    st.header("🌍 Mapa general de los orígenes de ataque")
    st.markdown(
        "Densidad de **todos** los eventos indexados, calculada dentro de Solr con `facet.heatmap` sobre el campo espacial `location` "
        "(no se descargan los documentos). Abajo, una muestra de las IPs más activas como puntos."
    )
    c1, c2 = st.columns([3, 1])
    n_pts = c2.slider("Puntos (IPs más activas)", 100, 5000, 1500, 100)
    try:
        resp = cliente.select({"q": "*:*", "rows": n_pts, "fl": "src_ip,pais,ciudad,servicio,datetime,latitud,longitud", "sort": "ataques_por_ip desc"})
    except SolrError as e:
        st.error(str(e))
        return
    df = docs_a_df(resp)
    m = mapa_base()
    capa_densidad(m)
    agregar_puntos(m, df)
    with c1:
        st.metric("Eventos indexados", f"{opciones['total']:,}")
    st_folium(m, height=560, use_container_width=True, returned_objects=[], key="mapa_general")


def pagina_acerca():
    st.header("Acerca de")
    st.markdown("""
**Datos:** eventos del *AWS Honeypot Attack Data* geolocalizados con *MaxMind GeoLite2 City* mediante un join por rango CIDR en Apache Spark
(ver el notebook `notebooks/Proyecto2_ETL_Spark.ipynb`). Cada documento de Solr es un evento de ataque con su ubicación (`location`), servicio atacado,
país/ciudad de origen y las banderas de anomalía calculadas por tres algoritmos.

**Secciones**
* **Búsqueda y filtros (A1–A11):** consultas convencionales – texto, AND/OR/NOT, rangos numéricos y de fechas, filtros `fq`, ordenamiento múltiple.
* **Facets (F1–F6):** field, range (fecha y numérico), query, anidados y con funciones estadísticas.
* **Geoespacial (G1–G3):** proximidad por radio, polígono dibujado y polígono + facets. El filtrado espacial lo ejecuta **Solr**
  (`{!geofilt}` y `Intersects(POLYGON(...))` sobre un `SpatialRecursivePrefixTreeFieldType`), nunca la aplicación.

Cada resultado incluye un panel *«Petición enviada a Apache Solr»* con los parámetros exactos de la consulta.
""")
    st.json({"solr": f"{url}/{coleccion}", "documentos": opciones["total"], "fechas": [opciones["fecha_min"], opciones["fecha_max"]]})


if pagina == "Mapa general":
    pagina_mapa_general()
elif pagina == "Acerca de":
    pagina_acerca()
else:
    grupo = [k for k, v in GRUPOS.items() if v == pagina][0]
    st.header(pagina)
    pagina_consultas(grupo)