import hashlib
import subprocess
import textwrap

import pytest
import fake_singleton
from fakes import VLANS_YAML, FakeController, live_rule
from fastapi.testclient import TestClient

from omada_core.engine import Engine
from omada_core.gitops import Git
from omada_service.app import create_app
from omada_service.config import Config, Token

PF_YAML = textwrap.dedent("""\
    ---
    # Port forwards (test fixture)

    port_forward_rules:
      # HTTPS
      - name: "web"
        enabled: true
        wan_interface: "WAN2"
        external_port: "443"
        forward_device: "server"
        forward_port: "443"
        protocol: tcp
        description: "HTTPS"

      # SSH
      - name: "ssh"
        enabled: true
        wan_interface: "WAN2"
        external_port: "29"
        forward_device: "server"
        forward_port: "22"
        protocol: tcp

    # Field Descriptions: trailing comment block
    """)

FILES = {
    "00_controller.yml": "---\nomada_controller_url: https://controller.example.invalid\nomada_site: test\n"
                         "omada_username: u\nomada_password: p\nverify_ssl: true\nomada_auto_cleanup: true\n",
    "infra_devices.yml": "---\ndevices:\n  - name: server\n    ip: \"192.0.2.10\"\n"
                         "  - name: nas\n    ip: \"192.0.2.20\"\n",
    "nat_port_forward.yml": PF_YAML,
    "infra_networks.yml": VLANS_YAML,
}


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo)] + list(args), check=True, stdout=subprocess.PIPE,
                          text=True).stdout


@pytest.fixture
def repo(tmp_path):
    """A git repo whose subdirectory is the inventory; plus an unrelated dirty file."""
    root = tmp_path / "repo"
    inv = root / "net" / "inventory"
    vars_dir = inv / "group_vars" / "all"
    vars_dir.mkdir(parents=True)
    for name, text in FILES.items():
        (vars_dir / name).write_text(text)
    (root / "other.txt").write_text("base\n")
    git(root, "init", "-q")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init")
    (root / "other.txt").write_text("user wip\n")
    git(root, "add", "other.txt")  # staged WIP must survive our commits
    return {"root": root, "inv": inv, "pf": vars_dir / "nat_port_forward.yml"}


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def _client(repo, tmp_path, guards=None, engine_kw=None, app_kw=None):
    ctl = FakeController([live_rule("web", "443"), live_rule("ssh", "29", fwd="22")])
    conf = Config(inventory_dir=str(repo["inv"]), audit_log=str(tmp_path / "audit.jsonl"), tokens=[
        Token("admin", sha("admin-token"), ["read", "edit", "apply"]),
        Token("viewer", sha("viewer-token"), ["read"]),
    ], guards={"port_forward": {"allowed_external_ports": ["443", "29", "80"]}, **(guards or {})},
        mcp={"allowed_hosts": ["testserver"]})
    eng = Engine(conf.inventory_dir, guards=conf.guards, git=Git(conf.inventory_dir, "omada-api", "a@example.invalid"),
                 client_factory=ctl, **(engine_kw or {}))
    with TestClient(create_app(conf, eng, **(app_kw or {}))) as c:
        c.ctl = ctl
        c.conf, c.sha, c.pf = conf, sha, repo["pf"]
        c.audit = tmp_path / "audit.jsonl"
        c.engine = eng
        yield c


@pytest.fixture
def client(repo, tmp_path):
    yield from _client(repo, tmp_path)


@pytest.fixture
def tunnel_repo(repo):
    """repo + the synthetic singleton's file (committed)."""
    path = repo["inv"] / "group_vars" / "all" / "tunnel.yml"
    path.write_text(fake_singleton.YAML)
    git(repo["root"], "add", str(path))
    git(repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "tunnel",
        "--", str(path))
    return dict(repo, tunnel=path)


@pytest.fixture
def sclient(tunnel_repo, tmp_path):
    """client with the synthetic singleton `tunnel` registered (engine + REST + MCP)."""
    from omada_core import engine as eng
    yield from _client(tunnel_repo, tmp_path, guards={"tunnel": {"allowed_ports": [51820, 51821, 51822]}},
                       engine_kw={"resources": [*eng.RESOURCES, fake_singleton.Tunnel()],
                                  "singletons": {fake_singleton.KEY: fake_singleton.SINGLETON}},
                       app_kw={"singletons": [fake_singleton.API]})
