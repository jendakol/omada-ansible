"""One Resource per service resource type; test_lifecycle.py runs the same scenarios for each."""
from dataclasses import dataclass
from typing import Callable

BASELINE = "Test-Port-Forward"  # the only port forward in the test inventory


@dataclass(frozen=True)
class Resource:
    path: str          # REST collection
    name: str          # object the scenarios create
    create: dict
    update: dict
    live: Callable     # ctl -> {name: controller object}
    drop: Callable     # (ctl, name): delete behind the service's back
    created: dict      # expected controller fields after create
    updated: dict      # ... after update


RESOURCES = {
    "port_forward": Resource(
        path="/port-forwards",
        name="e2e-web",
        create={"external_port": "8081", "forward_port": "80", "forward_ip": "192.168.10.50"},
        update={"forward_port": "8000", "enabled": False},
        live=lambda ctl: ctl.port_forwards(),
        drop=lambda ctl, name: ctl.delete_port_forward(name),
        created={"externalPort": "8081", "forwardPort": "80", "forwardIp": "192.168.10.50", "status": True},
        updated={"forwardPort": "8000", "status": False},
    ),
}
