"""prepare: provision the controller, create the test site, write inventory repo + service config.
cleanup: delete the test site."""
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
from urllib.parse import urlparse

import yaml

from omada import SITE, Controller

WORK = os.environ["E2E_WORK"]
MODE = os.environ["E2E_MODE"]  # docker | vault


def write_private(path, text):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(text)


def credentials():
    if MODE == "docker":
        return {"url": os.environ["E2E_CONTROLLER_URL"], "username": "e2e-admin",
                "password": "E2e-1-" + secrets.token_urlsafe(12), "verify": False}
    with open(WORK + "/vault.yml") as f:
        vault = yaml.safe_load(f)
    return {"url": vault["vault_omada_controller_url"], "username": vault["vault_omada_username"],
            "password": vault["vault_omada_password"], "verify": True}


def inventory_repo():
    repo = WORK + "/repo"
    inv = repo + "/inventory"
    os.makedirs(inv + "/group_vars/all")
    source = "/ansible/tests/inventories/test"
    shutil.copy(source + "/hosts.yml", inv)
    for name in ("infra_devices.yml", "infra_networks.yml", "nat_port_forward.yml", "security_ip_groups.yml",
                 "security_firewall.yml", "services_multicast.yml", "wireless_ppsk.yml",
                 "wireless_ssids.yml"):
        shutil.copy(f"{source}/group_vars/all/{name}", inv + "/group_vars/all/")
    with open(inv + "/group_vars/all/00_controller.yml", "w") as f:
        f.write("---\nomada_auto_cleanup: true\n")
    git = ["git", "-C", repo, "-c", "user.name=e2e", "-c", "user.email=e2e@localhost"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "init"]):
        subprocess.run(git + args, check=True)
    return repo


def prepare():
    creds = credentials()
    ctl = Controller(creds["url"], creds["username"], creds["password"], creds["verify"])
    if MODE == "docker":
        ctl.provision()
    ctl.wait_ready()
    ctl.login()
    ctl.recreate_site()

    repo = inventory_repo()
    tokens = {"full": secrets.token_hex(24), "readonly": secrets.token_hex(24)}
    scopes = {"full": ["read", "edit", "apply"], "readonly": ["read"]}
    os.makedirs(WORK + "/config", mode=0o700)
    os.makedirs(WORK + "/data")
    write_private(WORK + "/config/omada-api.yml", yaml.safe_dump({
        "inventory_dir": repo + "/inventory",
        "controller": {"url": creds["url"], "username": creds["username"], "password": creds["password"],
                       "site": SITE, "verify_ssl": creds["verify"]},
        "git": {"enabled": True, "author_name": "omada-api", "author_email": "omada-api@localhost"},
        "guards": {"port_forward": {"allowed_external_ports": ["8080", "8081", "8082", "8083", "8084"]}},
        "mcp": {"allowed_hosts": [urlparse(os.environ["E2E_SERVICE_URL"]).netloc]},
        "tokens": [{"name": n, "sha256": hashlib.sha256(t.encode()).hexdigest(), "scopes": scopes[n]}
                   for n, t in tokens.items()],
        "audit_log": WORK + "/data/audit.jsonl",
    }))
    write_private(WORK + "/state.json", json.dumps({**creds, "repo": repo, "tokens": tokens}))
    # extra-vars for the Ansible runs
    write_private(WORK + "/ansible-vars.json", json.dumps({
        "vault_omada_controller_url": creds["url"], "vault_omada_username": creds["username"],
        "vault_omada_password": creds["password"], "omada_controller_url": creds["url"],
        "omada_username": creds["username"], "omada_password": creds["password"],
        "omada_site": SITE, "verify_ssl": creds["verify"]}))


def cleanup():
    with open(WORK + "/state.json") as f:
        s = json.load(f)
    ctl = Controller(s["url"], s["username"], s["password"], s["verify"])
    ctl.login()
    ctl.delete_site()


if __name__ == "__main__":
    {"prepare": prepare, "cleanup": cleanup}[sys.argv[1]]()
