#!/bin/bash
# Idempotence check: on a converged site, a second full run must report changed=0.
# Runs setup -> full integration -> full integration again; fails unless the 2nd PLAY RECAP has changed=0.
# Runs against the isolated Test-Automation site; the site is cleaned up at the end.
#
# Usage: ./idempotence.sh [--keep-site]

set -uo pipefail

cd "$(dirname "$0")/.."
REPO=$(pwd)
KEEP_SITE=false
[ "${1:-}" = "--keep-site" ] && KEEP_SITE=true

VAULT_PASS_FILE="$HOME/.ansible/vault_pass"
VAULT_FILE="$REPO/tests/inventories/test/group_vars/all/vault.yml"
VAULT_VOLUME=()
VAULT_ARGS=()
if [ -f "$VAULT_PASS_FILE" ] && [ -f "$VAULT_FILE" ]; then
  VAULT_VOLUME=(-v "$VAULT_PASS_FILE:/tmp/vault_pass:ro")
  VAULT_ARGS=(--vault-password-file /tmp/vault_pass -e @/ansible/tests/inventories/test/group_vars/all/vault.yml)
fi

RUNNER_IMAGE=$(runner/build.sh)
LOG_DIR=$(mktemp -d /tmp/omada-idempotence.XXXXXX)

# Output goes to log files only: failed tasks may echo request bodies (credentials).
play() { # playbook, log file
  docker run --rm --network host --user "$(id -u):$(id -g)" \
    -e ANSIBLE_CONFIG=/ansible/tests/ansible.cfg -e ANSIBLE_NOCOLOR=1 \
    -e ANSIBLE_LOCAL_TEMP=/tmp -e ANSIBLE_REMOTE_TEMP=/tmp \
    -v "$REPO:/ansible" "${VAULT_VOLUME[@]}" -w /ansible/tests \
    "$RUNNER_IMAGE" \
    ansible-playbook "playbooks/$1" -i inventories/test/hosts.yml "${VAULT_ARGS[@]}" >"$2" 2>&1
}

recap() { awk '/^PLAY RECAP/{r=1; next} r && /ok=/{print "  " $0}' "$1"; }

cleanup() {
  if ! $KEEP_SITE; then
    echo "== Cleaning up test site"
    play 00_cleanup_test_site.yml "$LOG_DIR/cleanup.log" || echo "WARNING: cleanup failed, see $LOG_DIR/cleanup.log"
  fi
}
trap cleanup EXIT

echo "Logs: $LOG_DIR (may contain request data, do not share)"
echo "== Fresh test site"
play 00_cleanup_test_site.yml "$LOG_DIR/pre-cleanup.log" || true
play 00_setup_test_site.yml "$LOG_DIR/setup.log" || { echo "FAIL: site setup, see $LOG_DIR/setup.log"; exit 1; }

echo "== Run 1: full integration (converge)"
play 99_test_full_integration.yml "$LOG_DIR/run1.log" || { echo "FAIL: run 1, see $LOG_DIR/run1.log"; recap "$LOG_DIR/run1.log"; exit 1; }
recap "$LOG_DIR/run1.log"

echo "== Run 2: full integration (must change nothing)"
play 99_test_full_integration.yml "$LOG_DIR/run2.log" || { echo "FAIL: run 2, see $LOG_DIR/run2.log"; recap "$LOG_DIR/run2.log"; exit 1; }
recap "$LOG_DIR/run2.log"

CHANGED=$(awk '/^PLAY RECAP/{r=1; next} r {for(i=1;i<=NF;i++) if($i ~ /^changed=/){split($i,a,"="); s+=a[2]}} END{print s+0}' "$LOG_DIR/run2.log")
if [ "$CHANGED" -ne 0 ]; then
  echo "FAIL: second run reported changed=$CHANGED. Tasks that changed:"
  awk '/^TASK \[/{t=$0} /^changed:/{print "  " t}' "$LOG_DIR/run2.log" | sort | uniq -c
  exit 1
fi
echo "PASS: second run changed=0"
