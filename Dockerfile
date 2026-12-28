FROM alpine:3.21

ENV PYTHONUNBUFFERED=1 \
    PORT=8081 \
    TZ_NAME=Europe/Paris \
    NFT_FILE=/data/sets/perm_ban_v4.nft \
    CACHE_FILE=/cache/rdap_cache.json \
    STATS_FILE=/cache/stats_history.json

RUN apk add --no-cache \
      python3 \
      py3-pip \
      tzdata \
      bind-tools \
      mtr \
      ca-certificates \
    && pip3 install --no-cache-dir --break-system-packages maxminddb

WORKDIR /app

COPY app/server.py /app/server.py
COPY app/index.html /app/index.html
COPY app/dbip-city-lite-*.mmdb /app/

EXPOSE 8081

CMD ["python3", "/app/server.py"]
