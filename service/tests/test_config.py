"""omada_service.config.load: file format, scope and token validation, defaults, env path."""
import hashlib

import pytest

from omada_service.config import load

DIGEST = hashlib.sha256(b"test-token").hexdigest()


def write(tmp_path, text):
    path = tmp_path / "omada-api.yml"
    path.write_text(text)
    return str(path)


def test_valid_file(tmp_path):
    path = write(tmp_path, f"""
inventory_dir: /inventory
controller:
  url: https://controller.example.invalid
  site: test
guards:
  port_forward:
    allowed_external_ports: ["8080"]
git:
  enabled: false
  author_name: omada-api
  author_email: omada-api@example.invalid
audit_log: /data/audit.jsonl
tokens:
  - name: full
    sha256: {DIGEST.upper()}
    scopes: [read, edit, apply]
  - name: readonly
    sha256: {hashlib.sha256(b"ro").hexdigest()}
    scopes: [read]
""")
    conf = load(path)
    assert conf.inventory_dir == "/inventory"
    assert conf.controller == {"url": "https://controller.example.invalid", "site": "test"}
    assert conf.guards == {"port_forward": {"allowed_external_ports": ["8080"]}}
    assert conf.git_enabled is False
    assert (conf.git_author_name, conf.git_author_email) == ("omada-api", "omada-api@example.invalid")
    assert conf.audit_log == "/data/audit.jsonl"
    assert [(t.name, t.scopes) for t in conf.tokens] == [("full", ["read", "edit", "apply"]), ("readonly", ["read"])]
    assert conf.tokens[0].sha256 == DIGEST, "digests are stored lower-case"
    assert conf.authenticate("test-token").name == "full"
    assert conf.authenticate("wrong") is None


def test_unknown_scope_is_rejected(tmp_path):
    path = write(tmp_path, f"""
inventory_dir: /inventory
tokens:
  - name: bad
    sha256: {DIGEST}
    scopes: [read, admin]
""")
    with pytest.raises(ValueError, match=r"token bad: unknown scopes \['admin'\]"):
        load(path)


@pytest.mark.parametrize("tokens", ["", "tokens: []"])
def test_no_tokens_is_rejected(tmp_path, tokens):
    path = write(tmp_path, f"inventory_dir: /inventory\n{tokens}\n")
    with pytest.raises(ValueError, match="no tokens configured"):
        load(path)


def test_defaults(tmp_path):
    path = write(tmp_path, f"""
inventory_dir: /inventory
tokens:
  - name: only
    sha256: {DIGEST}
""")
    conf = load(path)
    assert conf.git_enabled is True
    assert conf.git_author_name is None and conf.git_author_email is None
    assert conf.controller == {}
    assert conf.guards == {}
    assert conf.audit_log is None
    assert conf.tokens[0].scopes == []


def test_path_comes_from_environment(tmp_path, monkeypatch):
    path = write(tmp_path, f"inventory_dir: /from-env\ntokens:\n  - name: t\n    sha256: {DIGEST}\n")
    monkeypatch.setenv("OMADA_API_CONFIG", path)
    assert load().inventory_dir == "/from-env"


def test_explicit_path_wins_over_environment(tmp_path, monkeypatch):
    path = write(tmp_path, f"inventory_dir: /explicit\ntokens:\n  - name: t\n    sha256: {DIGEST}\n")
    monkeypatch.setenv("OMADA_API_CONFIG", str(tmp_path / "missing.yml"))
    assert load(path).inventory_dir == "/explicit"
