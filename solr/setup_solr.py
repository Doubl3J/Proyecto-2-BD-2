#!/usr/bin/env python3
"""
Configura el esquema de la colección/core de Solr con la Schema API (idempotente).

  * Tipo de campo espacial  location_rpt  = SpatialRecursivePrefixTreeFieldType + JTS  (permite polígonos arbitrarios)
  * Campos del documento (ver notebook, sección 9)
  * copyField a  texto_busqueda  para búsqueda de texto libre

Uso:  python solr/setup_solr.py [--solr http://localhost:8983/solr] [--collection honeypot] [--reset]
"""
import argparse
import json
import sys
import time

import requests

FIELD_TYPES = [
    {
        "name": "location_rpt",
        "class": "solr.SpatialRecursivePrefixTreeFieldType",
        "spatialContextFactory": "JTS",          # habilita POLYGON/MULTIPOLYGON (requiere jts-core en el classpath)
        "autoIndex": "true",
        "validationRule": "repairBuffer0",       # repara polígonos inválidos (p. ej. auto-intersecciones)
        "geo": "true",
        "distErrPct": "0.025",
        "maxDistErr": "0.001",                   # ~110 m: suficiente para geolocalización por IP
        "distanceUnits": "kilometers",
    },
]

#            nombre                tipo       extras
FIELDS = [
    ("datetime", "pdate", {}), ("fecha", "pdate", {}),
    ("hora", "pint", {}), ("dia_semana", "string", {}), ("mes", "string", {}), ("franja_horaria", "string", {}),
    ("host", "string", {}), ("src_ip", "string", {}), ("proto", "string", {}),
    ("spt", "pint", {}), ("dpt", "pint", {}), ("servicio", "string", {}), ("puerto_privilegiado", "boolean", {}),
    ("repeticiones", "plong", {}),
    ("pais_codigo", "string", {}), ("pais", "string", {}), ("continente", "string", {}), ("subdivision", "string", {}),
    ("ciudad", "string", {}), ("zona_horaria", "string", {}), ("codigo_postal", "string", {}),
    ("accuracy_radius", "pint", {}), ("baja_precision_geo", "boolean", {}), ("ciudad_imputada", "boolean", {}),
    ("accuracy_imputado", "boolean", {}),
    ("latitud", "pfloat", {}), ("longitud", "pfloat", {}),
    ("location", "location_rpt", {"indexed": True, "stored": True}),
    ("dist_km_discrepancia", "pfloat", {}), ("pais_coincide", "boolean", {}),
    ("ataques_por_ip", "plong", {}), ("puertos_distintos_ip", "plong", {}),
    ("anomalia_zscore", "boolean", {}), ("anomalia_kmeans", "boolean", {}), ("anomalia_iforest", "boolean", {}),
    ("n_algoritmos_anomalia", "pint", {}), ("anomalia_consenso", "boolean", {}),
    ("texto_busqueda", "text_general", {"multiValued": True}),
]
COPY_FIELDS = [("pais", "texto_busqueda"), ("ciudad", "texto_busqueda"), ("subdivision", "texto_busqueda"),
               ("servicio", "texto_busqueda"), ("continente", "texto_busqueda"), ("src_ip", "texto_busqueda")]


def esperar_solr(base, intentos=40):
    for i in range(intentos):
        try:
            if requests.get(f"{base}/schema", timeout=3).status_code == 200:
                return
        except requests.RequestException:
            pass
        print(f"Esperando a Solr ({i + 1}/{intentos})…")
        time.sleep(3)
    sys.exit(f"No se pudo conectar con {base}. ¿Está corriendo `docker compose up -d`?")


def schema(base, comandos):
    """Envía uno o varios comandos a la Schema API.
    Varios comandos del mismo tipo requieren un JSON con claves repetidas ({"add-field":{..},"add-field":{..}}),
    algo que `requests.post(json=...)` no puede producir, así que se arma el cuerpo a mano."""
    if isinstance(comandos, dict):
        comandos = [comandos]
    cuerpo = "{" + ",".join(json.dumps(k) + ":" + json.dumps(v) for c in comandos for k, v in c.items()) + "}"
    r = requests.post(f"{base}/schema", data=cuerpo.encode("utf-8"), headers={"Content-Type": "application/json"}, timeout=120)
    if r.status_code != 200 or '"errors"' in r.text:
        sys.exit(f"Error en la Schema API:\n{r.text[:2500]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--solr", default="http://localhost:8983/solr")
    ap.add_argument("--collection", default="honeypot")
    ap.add_argument("--reset", action="store_true", help="borra todos los documentos antes de configurar")
    a = ap.parse_args()
    base = f"{a.solr.rstrip('/')}/{a.collection}"
    esperar_solr(base)

    if a.reset:
        requests.post(f"{base}/update?commit=true", json={"delete": {"query": "*:*"}}, timeout=120).raise_for_status()
        print("Documentos eliminados.")

    tipos = {t["name"] for t in requests.get(f"{base}/schema/fieldtypes").json()["fieldTypes"]}
    campos = {f["name"] for f in requests.get(f"{base}/schema/fields").json()["fields"]}
    copias = {(c["source"], c["dest"]) for c in requests.get(f"{base}/schema/copyfields").json()["copyFields"]}

    for t in FIELD_TYPES:
        schema(base, {("replace-field-type" if t["name"] in tipos else "add-field-type"): t})
        print(("Actualizado" if t["name"] in tipos else "Creado"), "tipo de campo:", t["name"])

    cmds = []
    for nombre, tipo, extra in FIELDS:
        d = {"name": nombre, "type": tipo, "stored": True, "indexed": True, **extra}
        if tipo not in ("location_rpt", "text_general"):
            d["docValues"] = True          # necesario para facets, ordenamiento y funciones estadísticas
        cmds.append({("replace-field" if nombre in campos else "add-field"): d})
    schema(base, cmds)
    print(f"{len(FIELDS)} campos configurados.")

    nuevos = [{"add-copy-field": {"source": s, "dest": d}} for s, d in COPY_FIELDS if (s, d) not in copias]
    if nuevos:
        schema(base, nuevos)
    print("Esquema listo en", base)


if __name__ == "__main__":
    main()
