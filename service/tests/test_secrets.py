"""Write-only secrets: key detection, masking of plans and responses, scrubbing of messages."""
import json

import pytest
from conftest import PF_YAML
from test_engine import engine, in_sync

from omada_core.changes import ApplyError, Change, InventoryError
from omada_core.client import OmadaError
from omada_core.port_forward import _port
from omada_core.secrets import is_secret_key, mask, scrub, secret_values

PW = "hunter2-fake"


@pytest.mark.parametrize("key", ["password", "securityKey", "privateKey", "presharedKey", "preshared_key",
                                 "wpa_psk", "psk", "ppsk_password", "api_key", "key", "secret", "access_token",
                                 "wireguardPrivateKey", "omada_password", "credentials",
                                 # fail closed: unknown names with a secret-like part
                                 "passcode", "adminPwd", "client-secret", "apiTokenValue", "privkey", "wgPrivate",
                                 "userCred", "ppskPassword"])
def test_secret_keys(key):
    assert is_secret_key(key)


@pytest.mark.parametrize("key", ["ppsk_profile", "public_key", "publicKey", "name", "bypass", "keyboard",
                                 "external_port", "ssid", "ip", "private_ip", "versionPsk", "encryptionPsk",
                                 "ppskProfileId", "ppsk_profiles", "pskSetting", "ppskSetting", "passthrough",
                                 "gikRekeyPskEnable", "omada_site_key", "pubkey", "peerPublicKey", "ppsk"])
def test_not_secret_keys(key):
    assert not is_secret_key(key)


def test_example_inventories_mask_only_their_secrets():
    """Every key of the example inventories: exactly the secret ones are flagged (no reference or setting)."""
    from pathlib import Path

    from ruamel.yaml import YAML

    keys: set[str] = set()

    def walk(v):
        if isinstance(v, dict):
            for k, x in v.items():
                keys.add(str(k))
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)

    root = Path(__file__).resolve().parents[2] / "examples" / "inventories"
    if not root.is_dir():
        pytest.skip("examples/ is not mounted (service/ tests run on their own)")
    files = sorted(root.glob("*/group_vars/all/*.yml*"))
    assert files
    for f in files:
        walk(YAML(typ="safe").load(f.read_text()))
    assert {k for k in keys if is_secret_key(k)} == {"omada_password", "password", "psk"}


def test_mask_nested_and_none():
    data = {"name": "x", "wifi": [{"securityKey": PW, "ppsk_profile": "kids"}], "password": None,
            "peers": {"public_key": "pub", "presharedKey": PW}}
    assert mask(data) == {"name": "x", "wifi": [{"securityKey": "***", "ppsk_profile": "kids"}], "password": None,
                          "peers": {"public_key": "pub", "presharedKey": "***"}}
    assert PW in json.dumps(data)  # the input is not modified


def test_change_to_dict_hides_but_still_compares():
    def change(new):
        return Change("update", "wifi", "w", "1", {"securityKey": [None, new], "ssid": ["a", "b"]},
                      {"name": "w", "securityKey": new, "nested": [{"privateKey": new}]})

    a, b, a2 = change(PW), change("another-fake"), change(PW)
    assert PW not in json.dumps(a.to_dict()) and a.to_dict()["fields"]["ssid"] == {"from": "a", "to": "b"}
    assert a.to_dict() == a2.to_dict() and a.to_dict() != b.to_dict()
    assert a.payload["securityKey"] == PW  # what is sent to the controller is untouched


def test_apply_error_payload_is_masked():
    c = Change("create", "wifi", "w", None, {}, {"securityKey": PW})
    err = ApplyError(OmadaError("boom"), [], c.to_dict())
    assert PW not in json.dumps(err.failed)


def test_scrub_and_secret_values():
    secrets = secret_values({"a": {"omada_password": PW, "n": 5}, "k": [{"token": "ab"}], "ok": "plain"})
    assert secrets == {PW, "ab"}
    assert scrub(f"login failed for {PW} and ab", secrets) == "login failed for *** and ab"  # too short to scrub


def test_error_text_masks_secret_key_value():
    with pytest.raises(InventoryError) as e:
        _port("r", "password", PW)
    assert PW not in str(e.value)


def test_engine_scrubs_inventory_secrets(repo):
    repo["pf"].write_text(PF_YAML + f"\nomada_password: \"{PW}\"\n")
    e = engine(repo, in_sync())
    e.inv.reload()
    assert e.scrub(f"HTTP 401 for {PW}") == "HTTP 401 for ***"
    e.controller_overrides = {"password": "override-fake"}
    assert e.scrub("x override-fake y") == "x *** y"


# -- PPSK entries: the list is not a secret, each `psk` is ---------------------------------------------------

PPSK = {"name": "kids", "ppsk": [{"name": "alice", "vlan": 10, "psk": PW}, {"name": "bob", "vlan": "IoT", "psk": "other-fake"}]}


def test_ppsk_list_masks_only_the_passwords():
    assert mask(PPSK) == {"name": "kids", "ppsk": [{"name": "alice", "vlan": 10, "psk": "***"},
                                                   {"name": "bob", "vlan": "IoT", "psk": "***"}]}
    assert secret_values(PPSK) == {PW, "other-fake"}
    assert PW in json.dumps(PPSK)  # the input is not modified


def test_ppsk_password_keys_stay_secret():
    for key in ("psk", "ppsk_password", "ppskPassword", "wpa_psk"):
        assert mask({"ppsk": [{key: PW}]}) == {"ppsk": [{key: "***"}]}


def test_ppsk_fingerprint_shows_a_changed_password_only():
    def fp(name, psk):
        return mask({"ppsk": [{"name": name, "vlan": 10, "psk": psk}]}, True)["ppsk"][0]

    a, same, other = fp("alice", PW), fp("alice", PW), fp("alice", "changed-fake")
    assert a == same and a["psk"] != other["psk"]
    assert a["psk"].startswith("***") and len(a["psk"]) > 3 and PW not in json.dumps(a)
    assert (a["name"], a["vlan"]) == ("alice", 10)


def test_ppsk_change_fields_and_payload_show_entries_and_fingerprints():
    def entries(psk):
        return [{"name": "alice", "vlan": 10, "psk": psk}, {"name": "bob", "vlan": "IoT", "psk": "other-fake"}]

    change = Change("update", "ppsk_profiles", "kids", "p1", {"ppsk": [entries(PW), entries("changed-fake")]},
                    {"name": "kids", "ppsk": entries("changed-fake")})
    d = change.to_dict()
    old, new = d["fields"]["ppsk"]["from"], d["fields"]["ppsk"]["to"]
    assert [(e["name"], e["vlan"]) for e in new] == [("alice", 10), ("bob", "IoT")]
    assert old[0]["psk"] != new[0]["psk"] and old[1]["psk"] == new[1]["psk"]  # only alice's password changed
    assert all(e["psk"].startswith("***") for e in old + new + d["payload"]["ppsk"])
    text = json.dumps(d)
    assert PW not in text and "changed-fake" not in text and "other-fake" not in text
    assert change.payload["ppsk"][0]["psk"] == "changed-fake"  # what is sent to the controller is untouched


def test_ppsk_entries_keep_stored_passwords_when_masked():
    from omada_core.engine import _restore_secrets

    old = {"ppsk": [{"name": "alice", "vlan": 10, "psk": PW}, {"name": "bob", "vlan": 20, "psk": "other-fake"}]}
    new = {"ppsk": [{"name": "bob", "vlan": 20, "psk": "***"}, {"name": "alice", "vlan": 11}]}  # as read back
    assert _restore_secrets(new, old) == {"ppsk": [{"name": "bob", "vlan": 20, "psk": "other-fake"},
                                                   {"name": "alice", "vlan": 11, "psk": PW}]}


def test_ppsk_yaml_diff_masks_the_passwords_only():
    from omada_core.secrets import redact_diff

    old = f'ppsk:\n  - name: "alice"\n    vlan: 10\n    psk: "{PW}"\n'
    new = old.replace(PW, "changed-fake")
    diff = ("--- a/w.yml\n+++ b/w.yml\n@@ -1,4 +1,4 @@\n ppsk:\n   - name: \"alice\"\n     vlan: 10\n"
            f"-    psk: \"{PW}\"\n+    psk: \"changed-fake\"")
    out = redact_diff(diff, lambda p: (old, new))
    assert PW not in out and "changed-fake" not in out
    assert 'name: "alice"' in out and "vlan: 10" in out
