#!/bin/bash
# Offline pre-commit checks: personal-data scan, Ansible syntax-check and service unit tests. Needs only Docker.
set -euo pipefail

cd "$(dirname "$0")/.."
REPO=$(pwd)
UIDGID="$(id -u):$(id -g)"
PYTEST_IMAGE=omada-service-test:local
RESULTS=()
FAILURES=0
START=$SECONDS

record() { # name status
    RESULTS+=("$2  $1")
    [ "$2" = PASS ] || FAILURES=$((FAILURES + 1))
}

syntax_check() { # playbook path relative to tests/ (the ansible.cfg dir)
    docker run --rm --name omada-ansible-check-syntax --network none --user "$UIDGID" \
        -e ANSIBLE_CONFIG=/ansible/tests/ansible.cfg \
        -e ANSIBLE_LOCAL_TEMP=/tmp -e ANSIBLE_REMOTE_TEMP=/tmp \
        -v "$REPO":/ansible -w /ansible/tests \
        "$RUNNER_IMAGE" \
        ansible-playbook --syntax-check -i inventories/test/hosts.yml "$1"
}

echo "== Personal data =="
if tests/scan-personal-data.sh; then
    record "personal data scan" PASS
else
    record "personal data scan" FAIL
fi

echo
echo "== Ansible syntax-check =="
RUNNER_IMAGE=$(runner/build.sh)
echo "runner image: $RUNNER_IMAGE"

PLAYBOOKS=(../playbooks/site.yml)
for f in tests/playbooks/*.yml; do
    PLAYBOOKS+=("playbooks/$(basename "$f")")
done

for pb in "${PLAYBOOKS[@]}"; do
    name=$(basename "$pb")
    if out=$(syntax_check "$pb" 2>&1); then
        record "syntax: $name" PASS
    else
        record "syntax: $name" FAIL
        echo "--- $name:"
        echo "$out"
    fi
done

echo
echo "== Service unit tests (pytest) =="
# Base image with git; the tests create temp git repos.
docker build -q -t "$PYTEST_IMAGE" - >/dev/null <<'EOF'
FROM python:3.13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
EOF

# Copy the source out of the bind mount so setuptools never writes into the worktree.
if docker run --rm --name omada-ansible-check-pytest --network bridge --user "$UIDGID" \
    -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$REPO/service":/src:ro \
    "$PYTEST_IMAGE" \
    sh -c 'cp -r /src /tmp/svc && python -m venv /tmp/venv \
        && /tmp/venv/bin/pip install -q "/tmp/svc[service,test]" \
        && cd /tmp/svc && /tmp/venv/bin/pytest -q -p no:cacheprovider'; then
    record "pytest: service/" PASS
else
    record "pytest: service/" FAIL
fi

echo
echo "== Summary =="
printf '%s\n' "${RESULTS[@]}"
echo "runtime: $((SECONDS - START))s"
if [ "$FAILURES" -eq 0 ]; then
    echo "RESULT: PASS (${#RESULTS[@]} checks)"
    exit 0
fi
echo "RESULT: FAIL ($FAILURES of ${#RESULTS[@]} checks failed)"
exit 1
