"""Manual check of a switch port write on a real switch, run by tests/switch-port-smoke.sh inside the omada-api
container: rename one free port through the REST API and rename it back. Only the label is ever planned to change.

prepare: write the service config and a throwaway inventory repo from the vault.
run: the check itself, against the service on 127.0.0.1."""
import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from ruamel.yaml import YAML

WORK = os.environ.get("SMOKE_WORK", "")
REPO = WORK + "/repo"
VARS = REPO + "/inventory/group_vars/all"
SETTINGS = ("label", "native", "tagged", "poe", "follows_profile")
TEMPORARY = ("smoke-test", "smoke-test-2")
BUSY = 120  # seconds


class Abort(Exception):
    pass


def write_private(path, text):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(text)


def git(*args):
    subprocess.run(["git", "-C", REPO, "-c", "user.name=smoke", "-c", "user.email=smoke@localhost", *args],
                   check=True)


def prepare(args):
    with open(WORK + "/vault.yml") as f:
        vault = YAML(typ="safe").load(f)
    token = secrets.token_hex(24)
    os.makedirs(VARS)
    # the inventory holds next to nothing: auto-cleanup must stay off
    write_private(VARS + "/00_controller.yml", "---\nomada_auto_cleanup: false\n")
    git("init", "-q")
    git("add", ".")
    git("commit", "-q", "-m", "init")
    write_private(WORK + "/token", token)
    write_private(WORK + "/omada-api.yml", json.dumps({
        "inventory_dir": REPO + "/inventory",
        "controller": {"url": vault["vault_omada_controller_url"], "username": vault["vault_omada_username"],
                       "password": vault["vault_omada_password"], "site": args.site,
                       "verify_ssl": not args.insecure},
        "git": {"enabled": True, "author_name": "smoke", "author_email": "smoke@localhost"},
        "tokens": [{"name": "smoke", "sha256": hashlib.sha256(token.encode()).hexdigest(),
                    "scopes": ["read", "edit", "apply"]}],
    }))


class Api:
    def __init__(self):
        self.url = f"http://127.0.0.1:{os.environ['PORT']}"
        with open(WORK + "/token") as f:
            self.token = f.read()

    def call(self, method, path, body=None):
        request = urllib.request.Request(
            self.url + "/api/v1" + path, method=method, data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        # 503: an apply (here one left running by Ctrl-C) is still using the controller
        deadline = time.time() + BUSY
        while True:
            try:
                with urllib.request.urlopen(request, timeout=120) as response:
                    return json.load(response)
            except urllib.error.HTTPError as e:
                if e.code != 503 or time.time() > deadline:
                    raise Abort(f"{method} {path}: HTTP {e.code} {e.read().decode(errors='replace')}") from e
                time.sleep(1)

    def wait_ready(self):
        deadline = time.time() + 60
        while True:
            try:
                urllib.request.urlopen(self.url + "/health", timeout=3)
                return
            except OSError:
                if time.time() > deadline:
                    raise Abort("the service did not start") from None
                time.sleep(0.5)


class Port:
    def __init__(self, api, switch, number):
        self.api, self.switch, self.number = api, switch, number

    def read(self):
        ports = self.api.call("GET", "/live/ports?" + urllib.parse.urlencode({"switch": self.switch}))
        for port in ports:
            if port["port"] == self.number:
                return port
        raise Abort(f"the switch has no port {self.number}")

    def plan(self, label, old):
        """Inventory label := `label`; the plan, which may only rename the port from `old`."""
        self.api.call("PATCH", "/switch-ports/" + urllib.parse.quote(self.switch, safe=""),
                      {"ports": [{"port": self.number, "label": label}]})
        plan = self.api.call("POST", "/plan")
        expected = [] if label == old else [("update", "switch_ports", f"{self.switch}/{self.number}",
                                             {"label": {"from": old, "to": label}})]
        planned = [(c["action"], c["resource"], c["name"], c.get("fields")) for c in plan["changes"]]
        if planned != expected or plan["violations"]:
            raise Abort("unexpected plan, nothing applied: " + json.dumps(
                {"changes": plan["changes"], "violations": plan["violations"]}, ensure_ascii=False))
        return plan

    def apply(self, plan):
        self.api.call("POST", "/apply", {"plan_id": plan["id"]})

    def check(self, label, before):
        now = self.read()
        wrong = [k for k in SETTINGS if now[k] != (label if k == "label" else before[k])]
        if wrong:
            raise Abort(f"the port does not read back as expected: {', '.join(wrong)}")


def add_device(api, switch):
    """The switch as the only device of the inventory, with the MAC the controller reports for that name."""
    found = [d for d in api.call("GET", "/live/devices") if d["name"] == switch and d["type"] == "switch"]
    if len(found) != 1:
        raise Abort(f"{len(found)} switches on the controller are named {switch!r}")
    write_private(VARS + "/infra_devices.yml",
                  json.dumps({"devices": [{"name": switch, "type": "switch", "mac": found[0]["mac"]}]}))
    git("add", ".")
    git("commit", "-q", "-m", "device")


def run(args):
    api = Api()
    api.wait_ready()
    add_device(api, args.switch)
    port = Port(api, args.switch, args.port)
    before = port.read()
    original = before["label"]
    where = f"port {args.port} of {args.switch!r}"
    if before["link"]:
        raise Abort(f"{where} has a link, use a free port")
    if before["protected"]:
        raise Abort(f"{where} is protected: {before['protected']}")
    if not original:
        raise Abort(f"{where} has no label, it could not be restored")
    temporary = next(t for t in TEMPORARY if t != original)

    # the current value first, committed: a failed apply is then rolled back to it
    port.apply(port.plan(original, original))
    plan = port.plan(temporary, original)
    print(f"plan: rename {where} from {original!r} to {temporary!r}, nothing else")
    if args.plan_only:
        print("plan only, nothing written")
        return
    if not args.yes and input("Write it and rename it back? [y/N] ").strip().lower() != "y":
        print("nothing written")
        return

    try:
        port.apply(plan)
        port.check(temporary, before)
        print("renamed and read back")
    finally:
        try:
            current = port.read()["label"]
            if current != original:
                port.apply(port.plan(original, current))
            port.check(original, before)
            print(f"original label {original!r} is back")
        except BaseException:
            print(f"RESTORE FAILED: set the label of {where} back to {original!r} by hand", file=sys.stderr)
            raise
    print("OK")


def arguments():
    parser = argparse.ArgumentParser(prog="tests/switch-port-smoke.sh", description=__doc__.split("\n\n")[0])
    parser.add_argument("--site", required=True, help="site of the switch")
    parser.add_argument("--switch", required=True, help="name of the switch on the controller")
    parser.add_argument("--port", required=True, type=int, help="a free port with a label")
    parser.add_argument("--plan-only", action="store_true", help="stop before the first write")
    parser.add_argument("--yes", action="store_true", help="do not ask before writing")
    parser.add_argument("--insecure", action="store_true", help="do not verify the controller's certificate")
    return parser


if __name__ == "__main__":
    command, argv = sys.argv[1], sys.argv[2:]
    options = arguments().parse_args(argv)
    try:
        {"prepare": prepare, "run": run}[command](options)
    except Abort as e:
        sys.exit(f"ERROR: {e}")
    except KeyboardInterrupt:
        sys.exit("interrupted")
