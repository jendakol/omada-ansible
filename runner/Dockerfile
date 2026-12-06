# Ansible runner for this playbook (Python 3.13; replaces the outdated quay.io/ansible/ansible-runner).
# ansible-core 2.19 changed templating semantics; move to it only after testing all roles.
FROM python:3.13-slim

RUN pip install --no-cache-dir "ansible-core>=2.18,<2.19" "requests>=2.32"

# USER/HOME let the image run under an arbitrary --user uid (no passwd entry).
ENV HOME=/tmp \
    USER=ansible \
    ANSIBLE_LOCAL_TEMP=/tmp/.ansible/tmp \
    ANSIBLE_REMOTE_TEMP=/tmp/.ansible/tmp \
    ANSIBLE_PYTHON_INTERPRETER=/usr/local/bin/python3 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /ansible
