#!/bin/bash
# End-to-end tests of omada-api against a real controller. Needs only Docker.
#   tests/e2e.sh              throwaway controller in Docker (default)
#   tests/e2e.sh --vault      your controller, credentials from vault.yml; touches only site Test-Automation
#   tests/e2e.sh --ansible    also run all tests/playbooks/test_*.yml against the same controller
# Env: OMADA_E2E_IMAGE (controller image), OMADA_E2E_VAULT (credentials file),
#      ANSIBLE_VAULT_PASSWORD_FILE (encrypted vault), OMADA_E2E_PORT (service port in --vault mode)
set -euo pipefail

cd "$(dirname "$0")/.."
REPO=$(pwd)
UIDGID="$(id -u):$(id -g)"
CONTROLLER_IMAGE=${OMADA_E2E_IMAGE:-mbentley/omada-controller:6.3-openj9}
MODE=docker
ANSIBLE_SUITE=0
for arg in "$@"; do
    case $arg in
        --vault) MODE=vault ;;
        --ansible) ANSIBLE_SUITE=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

RUN=omada-e2e-$$
CONTROLLER=$RUN-controller
SERVICE=$RUN-service
WORK=$(mktemp -d "${TMPDIR:-/tmp}/omada-e2e.XXXXXX")
START=$SECONDS

cleanup() {
    rc=$?
    set +e
    [ $rc -ne 0 ] && docker logs --tail 30 "$SERVICE" 2>&1
    docker rm -f "$SERVICE" >/dev/null 2>&1
    if [ "$MODE" = vault ] && [ -f "$WORK/state.json" ]; then
        py prepare.py cleanup || echo "WARNING: could not delete site Test-Automation"
    fi
    docker rm -f -v "$CONTROLLER" >/dev/null 2>&1
    [ "$MODE" = docker ] && docker network rm "$RUN" >/dev/null 2>&1
    rm -rf "$WORK"
    echo "runtime: $((SECONDS - START))s"
    [ $rc -eq 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
    exit $rc
}
trap cleanup EXIT
trap 'exit 130' INT TERM

py() { # script or module in tests/e2e
    docker run --rm --name omada-ansible-e2e-py --network "$NET" --user "$UIDGID" \
        -e E2E_MODE="$MODE" -e E2E_WORK="$WORK" -e E2E_SERVICE_URL="$SERVICE_URL" \
        -e E2E_CONTROLLER_URL="https://$CONTROLLER:8043" \
        -v "$REPO":/ansible:ro -v "$WORK":"$WORK" -w /ansible/tests/e2e \
        "$TEST_IMAGE" python "$@"
}

play() { # <log> ansible-playbook arguments...
    local log=$1
    shift
    docker run --rm --name omada-ansible-e2e-playbook --network "$NET" --user "$UIDGID" -e ANSIBLE_NOCOLOR=1 \
        -v "$REPO":/ansible:ro -v "$WORK":"$WORK" -w /ansible/tests \
        "$RUNNER_IMAGE" ansible-playbook -e "@$WORK/ansible-vars.json" "$@" >"$log" 2>&1
}

recap() { grep -A1 '^PLAY RECAP' "$1" | tail -1; }

fail_log() { # show why a playbook failed, without request headers or bodies
    grep -E '^(TASK|fatal|PLAY RECAP)|failed=' "$1" | grep -oE '^TASK.*|"msg": "[^"]{0,200}"|"errorCode": -?[0-9]+|failed=[0-9]+' | tail -8
}

echo "== Build images"
TEST_IMAGE=omada-e2e-test:local
SERVICE_IMAGE=omada-api:e2e
docker build -q -t "$TEST_IMAGE" tests/e2e >/dev/null
docker build -q -t "$SERVICE_IMAGE" service >/dev/null
RUNNER_IMAGE=$(runner/build.sh)

if [ "$MODE" = docker ]; then
    NET=$RUN
    SERVICE_URL=http://$SERVICE:8080
    SERVICE_ARGS=()
    echo "== Start throwaway controller ($CONTROLLER_IMAGE); running it accepts TP-Link's Terms of Use"
    docker network create "$NET" >/dev/null
    # no published ports: it must not see, or be seen by, real devices
    docker run -d --name "$CONTROLLER" --network "$NET" --memory 2500m --ulimit nofile=4096:8192 \
        "$CONTROLLER_IMAGE" >/dev/null
else
    NET=host
    PORT=${OMADA_E2E_PORT:-18014}
    SERVICE_URL=http://127.0.0.1:$PORT
    SERVICE_ARGS=(-e HOST=127.0.0.1 -e PORT="$PORT")
    VAULT=${OMADA_E2E_VAULT:-tests/inventories/test/group_vars/all/vault.yml}
    [ -f "$VAULT" ] || { echo "missing $VAULT (see vault.yml.example)" >&2; exit 2; }
    if head -1 "$VAULT" | grep -q '^\$ANSIBLE_VAULT'; then
        : "${ANSIBLE_VAULT_PASSWORD_FILE:?needed for an encrypted vault}"
        (umask 077; docker run --rm --name omada-ansible-e2e-vault --user "$UIDGID" -v "$(realpath "$VAULT")":/v.yml:ro \
            -v "$(realpath "$ANSIBLE_VAULT_PASSWORD_FILE")":/pass:ro "$RUNNER_IMAGE" \
            ansible-vault view --vault-password-file /pass /v.yml >"$WORK/vault.yml")
    else
        (umask 077; cp "$VAULT" "$WORK/vault.yml")
    fi
fi

echo "== Prepare controller, site Test-Automation, inventory"
py prepare.py prepare
# the networks, PPSK profiles and SSIDs of the test inventory; the service then finds them in sync
play "$WORK/vlans.log" ../playbooks/site.yml -i "$WORK/repo/inventory/hosts.yml" --tags vlans,ppsk,wifi \
    || { fail_log "$WORK/vlans.log"; exit 1; }

docker run -d --name "$SERVICE" --network "$NET" --user "$UIDGID" "${SERVICE_ARGS[@]}" \
    -v "$WORK/config":/config:ro -v "$WORK":"$WORK" "$SERVICE_IMAGE" >/dev/null

echo "== Service tests"
py -m pytest -q -p no:cacheprovider

echo "== Parity with Ansible (vlans, ppsk, wifi, port_forward, dhcp, ip_groups, firewall, multicast)"
site() { play "$1" ../playbooks/site.yml -i "$WORK/repo/inventory/hosts.yml" --tags vlans,ppsk,wifi,port_forward,dhcp,ip_groups,firewall,multicast || { fail_log "$1"; return 1; }; }
py parity.py seed
site "$WORK/parity1.log"
recap "$WORK/parity1.log"
recap "$WORK/parity1.log" | grep -q 'changed=0 ' || { echo "Ansible would change what the service applied"; exit 1; }
py parity.py drift
site "$WORK/parity2.log"
recap "$WORK/parity2.log"
py parity.py check
echo "parity OK"

if [ "$ANSIBLE_SUITE" = 1 ]; then
    echo "== Ansible playbook tests"
    failed=0
    for f in tests/playbooks/test_*.yml tests/playbooks/99_test_full_integration.yml; do
        name=$(basename "$f")
        play "$WORK/cleanup.log" playbooks/00_cleanup_test_site.yml || { fail_log "$WORK/cleanup.log"; exit 1; }
        play "$WORK/setup.log" playbooks/00_setup_test_site.yml || { fail_log "$WORK/setup.log"; exit 1; }
        if play "$WORK/test.log" "playbooks/$name"; then
            echo "PASS $name"
        else
            echo "FAIL $name"
            fail_log "$WORK/test.log"
            failed=1
        fi
    done
    [ $failed = 0 ]
fi
