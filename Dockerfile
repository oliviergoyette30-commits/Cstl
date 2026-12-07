# AMTHE : le serveur de controle et les commandes du SDK Python, dans une image.
#
# Construite et verifiee le 2026-11-27 : image de 246 Mo, serveur demarre,
# `docker exec amthe amthe-demo` -> "Tout est conforme : 7/7."
#
#   docker build -t amthe .
#   docker run -d --name amthe -p 5050:5050 -v amthe-data:/data \
#       -e AMTHE_POLICY_AUTHORS=owner_ops amthe
#   docker exec amthe cat /data/amthe_adn.db.server_key.pub   # cle publique du serveur, pour les gardes
#   docker exec -it amthe amthe-demo                          # la demonstration, 7 verifications
#
# - Les donnees (base, cle du serveur, audit) sont dans /data : gardez ce volume.
# - Le serveur ecoute sur 0.0.0.0:5050 DANS le conteneur ; les signatures sont
#   obligatoires. Hors d'une machine de confiance, ajoutez TLS (AMTHE_TLS_*).
# - L'API REST (tableau de bord, entree JSON) n'ecoute que sur 127.0.0.1 : avec
#   --network host sous Linux, ou depuis le conteneur (docker exec).

# Image Rust complete : OpenSSL et pkg-config y sont deja (aucun apt-get, donc
# aucun acces HTTP non chiffre : l'image se construit aussi derriere un proxy strict).
FROM rust:1.97-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --bin amthe_parser && strip target/release/amthe_parser

# python:slim contient deja les certificats et libssl dont le serveur a besoin.
FROM python:3.13-slim-bookworm
COPY --from=build /src/target/release/amthe_parser /usr/local/bin/amthe_parser
COPY sdk/python /opt/amthe-sdk
RUN pip install --no-cache-dir /opt/amthe-sdk && mkdir -p /root/.amthe
# amthe-demo cherche le serveur dans le depot : on lui donne le binaire installe.
ENV AMTHE_BINARY=/usr/local/bin/amthe_parser \
    AMTHE_BIND_HOST=0.0.0.0 \
    AMTHE_PORT=5050 \
    AMTHE_KB_VERIFY=off
WORKDIR /data
VOLUME ["/data"]
EXPOSE 5050
ENTRYPOINT ["amthe_parser"]
