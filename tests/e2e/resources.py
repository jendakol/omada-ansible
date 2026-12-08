"""One Resource per service resource type; test_lifecycle.py runs the same scenarios for each."""
from dataclasses import dataclass
from typing import Callable

BASELINE = "Test-Port-Forward"  # the only port forward in the test inventory


@dataclass(frozen=True)
class Resource:
    path: str          # REST collection
    name: str          # object the scenarios create
    baseline: tuple    # names the test inventory defines; every test starts and ends with exactly these
    create: dict       # service input
    update: dict       # service input
    rogue: dict        # controller fields (incl. "name") of an object created behind the service's back
    drift: dict        # controller fields changed behind the service's back
    live: Callable     # ctl -> {name: controller object}
    drop: Callable     # (ctl, name): delete behind the service's back
    direct_create: Callable  # (ctl, fields): create behind the service's back
    direct_update: Callable  # (ctl, name, fields): change behind the service's back
    created: dict      # expected controller fields after create
    updated: dict      # ... after update


RESOURCES = {
    "port_forward": Resource(
        path="/port-forwards",
        name="e2e-web",
        baseline=(BASELINE,),
        create={"external_port": "8081", "forward_port": "80", "forward_ip": "192.168.10.50"},
        update={"forward_port": "8000", "enabled": False},
        rogue={"name": "e2e-rogue", "externalPort": "8085", "forwardPort": "80",
               "forwardIp": "192.168.10.60", "protocol": 1},
        drift={"forwardPort": "9000"},
        live=lambda ctl: ctl.port_forwards(),
        drop=lambda ctl, name: ctl.delete_port_forward(name),
        direct_create=lambda ctl, fields: ctl.create_port_forward(fields),
        direct_update=lambda ctl, name, fields: ctl.update_port_forward(name, fields),
        created={"externalPort": "8081", "forwardPort": "80", "forwardIp": "192.168.10.50", "status": True},
        updated={"forwardPort": "8000", "status": False},
    ),
}
