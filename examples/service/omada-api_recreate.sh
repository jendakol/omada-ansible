#!/bin/bash
# Build and (re)start the omada-api container. Adjust the paths to your setup.
set -ex

# Only the inventory repo is mounted (ideally a dedicated one), at the same path as on the host:
# inventory_dir in omada-api.yml is that path. Config and audit log live outside of it.
INVENTORY=/srv/omada-inventory

docker build -t omada-api:local $INVENTORY/playbook/service

docker stop omada-api || true
docker rm omada-api || true

# Runs as the inventory owner so commits and edited files keep their ownership.
docker run -d \
  --name omada-api \
  --restart always \
  --user "$(stat -c %u:%g $INVENTORY)" \
  -p 127.0.0.1:8014:8080 \
  -v /srv/omada-api/config:/config:ro \
  -v /srv/omada-api/data:/data \
  -v $INVENTORY:$INVENTORY \
  omada-api:local

for _ in $(seq 30); do curl -fs localhost:8014/health && exit 0; sleep 1; done
exit 1
