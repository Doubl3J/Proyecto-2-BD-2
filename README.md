# Proyecto #2 – ETL con Spark, Solr y consultas geoespaciales


Pipeline: `honeypot.csv` + GeoLite2 (CIDR) → **Spark** (limpieza, imputación, anomalías, join por rango de IP) → `jsonl.gz` → **Solr** (campo espacial RPT + JTS) → **app Streamlit** (consultas, facets, radio y polígonos).

## Estructura
```
notebooks/Proyecto2_ETL_Spark.ipynb   ETL completo documentado (Etapa 1)
solr/        Dockerfile (Solr 9 + JTS), setup_solr.py (esquema), index_solr.py (carga)
app/         app.py (interfaz), queries.py , solr_client.py (cliente y constructores)
docs/        Documentacion_Aplicacion.md 
data/raw/    ← aquí van los 3 CSV reales 
data/clean/  ← salida del notebook (jsonl)
```

## Reproducir
1. `pip install -r requirements.txt`.
2. Ejecutar todo el notebook Proyecto2_ETL_Spark.ipynb
3. `docker compose up -d --build` 
4. `python solr/setup_solr.py` · `python solr/index_solr.py` 
5. `streamlit run app/app.py` → http://localhost:8501

