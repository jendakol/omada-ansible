#!/bin/bash
# Build the Ansible runner image (cached after the first run) and print its tag.
set -e
TAG=omada-ansible-runner:local
docker build -q -t "$TAG" "$(dirname "$0")" >/dev/null
echo "$TAG"
