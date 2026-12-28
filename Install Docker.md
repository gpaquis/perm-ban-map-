Build Process:

docker build -t perm-ban-map:alpine .
docker rm -f perm-ban-map
docker run -d \
  --name perm-ban-map \
  --restart unless-stopped \
  --cap-add=NET_RAW \
  -p 81:8081 \
  -e PORT=8081 \
  -e TZ_NAME=Europe/Paris \
  -e NFT_FILE=/data/sets/perm_ban_v4.nft \
  -e CACHE_FILE=/cache/rdap_cache.json \
  -e STATS_FILE=/cache/stats_history.json \
  -v /etc/nftables.d/sets:/data/sets:ro \
  -v /var/cache/perm-ban-map:/cache \
  perm-ban-map:alpine
