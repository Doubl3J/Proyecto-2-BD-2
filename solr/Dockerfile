FROM solr:9.7

# Las consultas por polígono (SpatialRecursivePrefixTreeFieldType + WKT POLYGON) requieren JTS en el classpath.
# Solr no lo incluye por licencia (EPL/EDL), por eso se descarga de Maven Central.
USER root
ADD --chmod=644 https://repo1.maven.org/maven2/org/locationtech/jts/jts-core/1.19.0/jts-core-1.19.0.jar \
    /opt/solr/server/solr-webapp/webapp/WEB-INF/lib/jts-core-1.19.0.jar
USER solr
