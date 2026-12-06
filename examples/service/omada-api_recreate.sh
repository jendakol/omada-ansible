#!/bin/bash
# Build and (re)start the omada-api container. Adjust the paths to your setup.
set -ex

REPO=/srv/my-config                          # private git repo holding the inventory
SRC=$REPO/omada-inventory/playbook/service   # this directory of the public repo (submodule)
CONFIG_DIR=$REPO/config/omada-api            # contains omada-api.yml
DATA_DIR=/var/lib/omada-api                  # audit log
PORT=8014
IMAGE=omada-api:local

docker build -t $IMAGE "$SRC"

docker stop omada-api || true
docker rm omada-api || true

# Runs as the repo owner so commits and edited files keep their ownership.
docker run -d \
  --name omada-api \
  --restart always \
  --user "$(stat -c %u:%g "$REPO")" \
  -p 127.0.0.1:$PORT:8080 \
  -v "$CONFIG_DIR":/config:ro \
  -v "$DATA_DIR":/data \
  -v "$REPO":"$REPO" \
  $IMAGE

for _ in $(seq 30); do curl -fs localhost:$PORT/health && exit 0; sleep 1; done
exit 1
