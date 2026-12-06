#!/usr/bin/python
"""Sync NAT port forwarding rules in one controller session (uses omada_core from service/src)."""

DOCUMENTATION = r"""
module: omada_port_forward
short_description: Sync Omada NAT port forwarding rules
description:
  - Fetches live rules once, diffs them with I(rules) and only writes what differs.
  - Requires C(service/src) of this repository on PYTHONPATH (see the port_forward role).
options:
  url: {type: str, required: true}
  username: {type: str, required: true}
  password: {type: str, required: true, no_log: true}
  site: {type: str, required: true}
  verify_ssl: {type: bool, default: true}
  rules: {type: list, elements: dict, default: []}
  devices: {type: list, elements: dict, default: []}
  cleanup: {type: bool, default: false, description: Delete controller rules not in I(rules).}
  allowed_external_ports: {type: list, elements: str, description: Refuse enabled rules exposing other ports.}
"""

import traceback

from ansible.module_utils.basic import AnsibleModule

try:
    from omada_core import port_forward as pf
    from omada_core.changes import InventoryError
    from omada_core.client import OmadaClient, OmadaError
    IMPORT_ERROR = None
except Exception:  # ImportError, or syntax/typing errors on an old interpreter
    IMPORT_ERROR = traceback.format_exc()


def main():
    module = AnsibleModule(
        argument_spec=dict(
            url=dict(type="str", required=True),
            username=dict(type="str", required=True),
            password=dict(type="str", required=True, no_log=True),
            site=dict(type="str", required=True),
            verify_ssl=dict(type="bool", default=True),
            rules=dict(type="list", elements="dict", default=[]),
            devices=dict(type="list", elements="dict", default=[]),
            cleanup=dict(type="bool", default=False),
            allowed_external_ports=dict(type="list", elements="str", default=None),
        ),
        supports_check_mode=True,
    )
    if IMPORT_ERROR:
        module.fail_json(msg="omada_core not importable: needs Python >= 3.13 (runner/ image) "
                             "and PYTHONPATH=<repo>/service/src", exception=IMPORT_ERROR)
    p = module.params
    try:
        with OmadaClient(p["url"], p["username"], p["password"], p["site"], p["verify_ssl"]) as client:
            state = pf.fetch(client)
            desired = pf.desired_state(p["rules"], p["devices"], state["wan"])
            bad = pf.guard_violations(desired, p["allowed_external_ports"])
            if bad:
                module.fail_json(msg="; ".join(bad))
            changes = pf.diff(desired, state["live"], p["cleanup"])
            if changes and not module.check_mode:
                pf.apply(client, changes)
    except (InventoryError, OmadaError) as e:
        module.fail_json(msg=str(e))
    summary = [c.to_dict() for c in changes]
    for c in summary:
        c.pop("payload", None)
    module.exit_json(changed=bool(changes), changes=summary,
                     diff={"before": "", "after": "\n".join("{} {}".format(c["action"], c["name"]) for c in summary)})


if __name__ == "__main__":
    main()
