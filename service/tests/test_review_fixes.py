"""Vault-encrypted inventory, secret masking in the audit log, unusual file names."""
import json

import pytest
from conftest import git
from test_engine import engine, in_sync

from omada_core.changes import InventoryError
from omada_core.gitops import Git
from omada_core.secrets import MASK, mask
from omada_service.config import Token
from omada_service.ops import Ops, current_token

VAULT = "$ANSIBLE_VAULT;1.1;AES256\n61626364\n"


def test_encrypted_vault_file_is_skipped(repo):
    (repo["inv"] / "group_vars/all/vault.yml").write_text(VAULT)
    e = engine(repo, in_sync())
    assert [r["name"] for r in e.list_items("port_forward_rules")] == ["web", "ssh"]
    assert e.plan()["changes"] == []


@pytest.mark.parametrize("key,var,value,override", [
    ("password", "omada_password", '"{{ vault_omada_password }}"', "p"),
    ("password", "omada_password", "!vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  6162", "p"),
    ("verify_ssl", "verify_ssl", '"{{ vault_verify_ssl }}"', True),
])
def test_templated_controller_setting_needs_override(repo, key, var, value, override):
    path = repo["inv"] / "group_vars/all/00_controller.yml"
    text = path.read_text()
    old = next(line for line in text.splitlines() if line.startswith(var + ":"))
    path.write_text(text.replace(old, f"{var}: {value}"))
    with pytest.raises(InventoryError, match=f"{key} .*controller:"):
        engine(repo, in_sync()).plan()
    e = engine(repo, in_sync())
    e.controller_overrides = {key: override}
    assert e.plan()["changes"] == []


def test_mask():
    args = {"name": "guest", "fields": {"psk": "s1", "wifi_password": "s2", "private_key": "s3", "key": "s4",
                                         "keys": [{"psk": "s5", "name": "k"}], "ssid": "open", "psk_unset": None}}
    masked = mask(args)
    assert not any(f"s{i}" in json.dumps(masked) for i in range(1, 6))
    assert masked["fields"]["ssid"] == "open" and masked["fields"]["psk"] == MASK
    assert masked["fields"]["psk_unset"] is None


def test_audit_log_masks_secrets(tmp_path):
    path = tmp_path / "audit.jsonl"
    ops = Ops(engine=None, audit_path=str(path))
    reset = current_token.set(Token("t", "x", ["edit"]))
    try:
        ops._run("edit", "set_ssid", {"name": "guest", "fields": {"psk": "top-secret"}}, lambda: {"action": "updated"})
        with pytest.raises(PermissionError):
            ops._run("apply", "apply", {"fields": {"password": "top-secret"}}, lambda: None)
    finally:
        current_token.reset(reset)
    text = path.read_text()
    assert "top-secret" not in text and text.count(MASK) == 2


def test_dirty_and_restore_with_unusual_file_names(repo):
    g = Git(str(repo["inv"]))
    odd = repo["inv"] / "group_vars/all/a b žluťoučký.yml"
    odd.write_text("---\nx: 1\n")
    assert g.dirty([odd]) == [odd]
    rel = str(odd.relative_to(repo["root"]))
    git(repo["root"], "add", "--", rel)
    git(repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "odd",
        "--only", "--", rel)
    assert g.dirty([odd]) == []
    odd.write_text("---\nx: 2\n")
    assert g.dirty([odd]) == [odd]
    assert g.restore([odd]) == [rel]
    assert odd.read_text() == "---\nx: 1\n"
