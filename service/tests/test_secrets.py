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
                                 "gikRekeyPskEnable", "omada_site_key", "pubkey", "peerPublicKey"])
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
