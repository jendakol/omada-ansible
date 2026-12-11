#!/bin/bash
# Manual check of a switch port write on a REAL switch; never run by check.sh or e2e.sh. Needs only Docker.
#   tests/switch-port-smoke.sh --site <site> --switch <name> --port <n> [--plan-only] [--yes] [--insecure]
# Renames the free port through a local omada-api and renames it back; nothing but the label is written.
# Env: OMADA_E2E_VAULT (credentials file), ANSIBLE_VAULT_PASSWORD_FILE (encrypted vault), OMADA_E2E_PORT
set -euo pipefail

cd "$(dirname "$0")/.."
REPO=$(pwd)
UIDGID="$(id -u):$(id -g)"
SERVICE=omada-smoke-$$
IMAGE=omada-api:smoke
PORT=${OMADA_E2E_PORT:-18014}
VAULT=${OMADA_E2E_VAULT:-tests/inventories/test/group_vars/all/vault.yml}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/omada-smoke.XXXXXX")

cleanup() {
    docker rm -f "$SERVICE" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

[ -f "$VAULT" ] || { echo "missing $VAULT (see vault.yml.example)" >&2; exit 2; }
if head -1 "$VAULT" | grep -q '^\$ANSIBLE_VAULT'; then
    : "${ANSIBLE_VAULT_PASSWORD_FILE:?needed for an encrypted vault}"
    (umask 077; docker run --rm --name "$SERVICE-vault" --user "$UIDGID" -v "$(realpath "$VAULT")":/v.yml:ro \
        -v "$(realpath "$ANSIBLE_VAULT_PASSWORD_FILE")":/pass:ro "$(runner/build.sh)" \
        ansible-vault view --vault-password-file /pass /v.yml >"$WORK/vault.yml")
else
    (umask 077; cp "$VAULT" "$WORK/vault.yml")
fi

docker build -q -t "$IMAGE" service >/dev/null

# host network: reaches the controller like this machine does, and creates no Docker network
OPTS=(--user "$UIDGID" --network host -e HOST=127.0.0.1 -e PORT="$PORT" -e SMOKE_WORK="$WORK"
    -e OMADA_API_CONFIG="$WORK/omada-api.yml" -v "$WORK":"$WORK" -v "$REPO/tests/e2e":/smoke:ro)
SMOKE=(python /smoke/switch_port_smoke.py)

docker run --rm --name "$SERVICE-prepare" "${OPTS[@]}" "$IMAGE" "${SMOKE[@]}" prepare "$@"
docker run -d --name "$SERVICE" "${OPTS[@]}" "$IMAGE" >/dev/null

TTY=(-i)
[ -t 0 ] && TTY=(-it)
# Ctrl-C must not remove the service while the port is renamed; on a terminal it reaches the script, which restores
trap '' INT TERM
docker exec "${TTY[@]}" "$SERVICE" "${SMOKE[@]}" run "$@"
