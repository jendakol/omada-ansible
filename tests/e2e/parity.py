"""Service and Ansible roles must agree on the same inventory. Steps around two ansible-playbook runs:
seed  - create port forwards and a DHCP reservation through the service; Ansible must then report changed=0
drift - delete a rule and the reservation behind both; Ansible must then recreate them
check - after Ansible's repair the service must have nothing to do"""
import sys

PARITY_MAC = "AA-BB-CC-DD-EE-70"

from harness import Api, controller

api, ctl = Api(), controller()
step = sys.argv[1]
if step == "seed":
    api.ok("PATCH", "/port-forwards/parity-dev",
           {"external_port": "8082", "forward_port": "22", "forward_device": "test-device-2"})
    api.ok("PATCH", "/port-forwards/parity-udp",
           {"external_port": "8084", "forward_port": "53", "forward_ip": "192.168.10.50",
            "protocol": "udp", "enabled": False})
    api.ok("PATCH", "/devices/parity-host", {"mac": PARITY_MAC, "network": "Test-IoT", "ip": "192.168.20.70",
                                             "hostname": "parity-client", "description": "parity"})
    api.apply(("create", "parity-dev"), ("create", "parity-udp"), ("create", "parity-host"))
elif step == "drift":
    ctl.delete_port_forward("parity-udp")
    ctl.delete_reservation(PARITY_MAC)
elif step == "check":
    assert "parity-udp" in ctl.port_forwards(), "Ansible did not recreate the rule"
    assert ctl.reservations()[PARITY_MAC]["clientName"] == "parity-client", "Ansible did not recreate the reservation"
    plan = api.plan()
    assert plan["changes"] == [], plan["changes"]
