# ---------- Étape 1 : build ----------
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /build
COPY pom.xml .
# Cache les dépendances Maven dans une couche séparée (accélère les rebuilds)
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B clean package -DskipTests

# ---------- Étape 2 : exécution ----------
FROM eclipse-temurin:17-jre-jammy
WORKDIR /app

# libpcap est nécessaire au runtime pour la capture réseau (Pcap4J s'appuie dessus)
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpcap0.8 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=build /build/target/java-nids.jar app.jar

RUN mkdir -p /app/logs /app/database

EXPOSE 8080

# NOTE IMPORTANTE : la capture de paquets nécessite des privilèges réseau
# élevés (CAP_NET_RAW/CAP_NET_ADMIN). Sous Docker, le plus simple pour un
# lab est de lancer le conteneur avec --network host --cap-add=NET_RAW
# --cap-add=NET_ADMIN (voir docker-compose.yml et le README).
ENTRYPOINT ["java", "-jar", "app.jar"]
