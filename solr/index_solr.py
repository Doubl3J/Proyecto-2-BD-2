#!/usr/bin/env python3
"""
Indexa en Solr el archivo JSON Lines (.jsonl o .jsonl.gz) generado por el notebook de Spark.

Uso:  python solr/index_solr.py --file data/clean/honeypot_geolite_clean.jsonl
"""
import argparse
import gzip
import json
import sys
import time
from pathlib import Path

import requests


def leer_lotes(ruta, tam):
    abrir = gzip.open if str(ruta).endswith(".gz") else open
    lote = []
    with abrir(ruta, "rt", encoding="utf-8") as f:
        for linea in f:
            linea = linea.strip()
            if not linea:
                continue
            lote.append(json.loads(linea))
            if len(lote) >= tam:
                yield lote
                lote = []
    if lote:
        yield lote


def enviar(url, lote, reintentos=4):
    for i in range(reintentos):
        try:
            r = requests.post(url, data=json.dumps(lote).encode("utf-8"), headers={"Content-Type": "application/json"}, timeout=300)
            if r.status_code == 200:
                return
            err = r.text[:600]
        except requests.RequestException as e:
            err = str(e)
        print(f"  intento {i + 1} falló: {err}")
        time.sleep(2 * (i + 1))
    sys.exit("No se pudo indexar un lote; abortando.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default="data/clean/honeypot_geolite_clean.jsonl")
    ap.add_argument("--solr", default="http://localhost:8983/solr")
    ap.add_argument("--collection", default="honeypot")
    ap.add_argument("--batch", type=int, default=5000)
    ap.add_argument("--reset", action="store_true", help="borra los documentos existentes antes de indexar")
    a = ap.parse_args()
    if not Path(a.file).exists():
        sys.exit(f"No existe {a.file}. Ejecute primero el notebook de Spark.")
    base = f"{a.solr.rstrip('/')}/{a.collection}"
    if a.reset:
        requests.post(f"{base}/update?commit=true", json={"delete": {"query": "*:*"}}, timeout=300).raise_for_status()
        print("Colección vaciada.")
    total, t0 = 0, time.time()
    for lote in leer_lotes(a.file, a.batch):
        enviar(f"{base}/update?commit=false", lote)
        total += len(lote)
        print(f"  {total:,} documentos enviados ({time.time() - t0:.0f}s)")
    requests.get(f"{base}/update?commit=true", timeout=600).raise_for_status()
    n = requests.get(f"{base}/select", params={"q": "*:*", "rows": 0}).json()["response"]["numFound"]
    print(f"Indexación terminada: {total:,} enviados, {n:,} documentos en Solr ({time.time() - t0:.0f}s).")
    if n != total:
        print("AVISO: la cantidad en Solr difiere de la enviada (¿ids repetidos o documentos rechazados?).")


if __name__ == "__main__":
    main()
