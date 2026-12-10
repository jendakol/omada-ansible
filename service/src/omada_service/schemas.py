"""Response models of the REST API; they define the published OpenAPI schema (service/openapi.yaml).
Secret fields (passwords, keys) must be write-only: only in request models, marked with WRITE_ONLY."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, create_model

WRITE_ONLY = {"writeOnly": True}  # json_schema_extra for secret request fields


class Error(BaseModel):
    detail: str | list[Any] = Field(description="Message, or a list of validation errors for malformed requests")


class PortForward(BaseModel):
    """A port forward rule as stored in the inventory YAML."""

    model_config = ConfigDict(populate_by_name=True)

    name: str
    enabled: bool | None = None
    wan_interfaces: list[str] | None = None
    wan_interface: str | None = None
    interface_wan_port_ids: list[str] | None = None
    virtual_wan_ids: list[str] | None = None
    external_port: str | int | None = None
    forward_device: str | None = None
    forward_ip: str | None = None
    forward_port: str | int | None = None
    protocol: str | None = None
    dmz: bool | None = None
    from_: int | str | None = Field(None, alias="from")
    description: str | None = None


class Vlan(BaseModel):
    """A VLAN (network) as stored in the inventory YAML; the name identifies it, the controller pairs it by id."""

    name: str
    id: int | None = None
    subnet: str | None = None
    dhcp_enabled: bool | None = None
    dhcp_range_start: str | None = None
    dhcp_range_end: str | None = None
    dns_servers: list[str] | None = None
    domain: str | None = Field(None, description="Not applied (the vlans role ignores it)")
    lease_time: int | None = None


class PpskEntry(BaseModel):
    """An entry of a PPSK profile; its password is write-only and never returned."""

    name: str
    vlan: int | str | None = Field(None, description="VLAN name or number; missing = the SSID's default VLAN")


class PpskProfile(BaseModel):
    """A PPSK profile as stored in the inventory YAML (passwords are not shown)."""

    name: str
    entries: list[PpskEntry] | None = None


class WifiSsid(BaseModel):
    """A Wi-Fi SSID as stored in the inventory YAML (the password is not shown)."""

    name: str
    ppsk_profile: str | None = None
    vlan: int | None = Field(None, description="VLAN id of an inventory VLAN")
    enabled: bool | None = None
    broadcast_ssid: bool | None = None
    guest_network: bool | None = None
    mac_based_vlan: bool | None = Field(None, description="Not implemented")
    security: str | None = Field(None, description="Not applied (the role computes it)")
    band: str | None = Field(None, description="Not applied (the role computes it)")
    default_network: str | None = Field(None, description="Not applied (the role ignores it)")


class SwitchPortEntry(BaseModel):
    """A managed port as stored in the inventory YAML; a missing field is not managed."""

    port: int
    label: str | None = None
    native: str | None = Field(None, description="Untagged network name")
    tagged: str | list[str] | None = Field(None, description="none | all | network names")
    poe: bool | None = None


class SwitchPortSet(BaseModel):
    """The managed ports of one switch; `name` is a device of the inventory."""

    name: str
    ports: list[SwitchPortEntry]


class Multicast(BaseModel):
    """mDNS forwarding as stored in the inventory YAML (one gateway rule on the controller)."""

    enabled: bool | None = Field(None, description="false (or missing): the controller's rule is left alone")
    rule_name: str | None = Field(None, description="Name of the rule; default 'mDNS forward'")
    service_networks: list[str] | None = Field(None, description="VLAN names where the services are")
    client_networks: list[str] | None = Field(None, description="VLAN names where the clients are")
    profile_ids: list[str] | None = Field(None, description="Service profiles; default buildIn-1 .. buildIn-10")


class Device(BaseModel):
    """A device registry entry as stored in the inventory YAML. With ip + network it gets a DHCP reservation."""

    name: str
    mac: str | None = None
    network: str | None = None
    type: str | None = None
    ip: str | None = None
    hostname: str | None = None
    description: str | None = None


class IpListEntry(BaseModel):
    ip: str
    mask: int | str
    description: str | None = None


class IpGroup(BaseModel):
    """An IP group as stored in the inventory YAML (controller type 0, or 3 with ipv6_addresses)."""

    name: str
    description: str | None = None
    devices: list[str] | None = None
    addresses: list[str] | None = None
    ip_list: list[IpListEntry] | None = None
    ipv6_addresses: list[str] | None = None


class IpPortGroup(BaseModel):
    """An IP-Port group as stored in the inventory YAML (controller type 1)."""

    name: str
    description: str | None = None
    devices: list[str] | None = None
    addresses: list[str] | None = None
    ip_list: list[IpListEntry] | None = None
    ports: list[int | str] | None = None


class FirewallDirection(BaseModel):
    lan_to_lan: bool | None = None
    lan_to_wan: bool | None = None
    wan_in_ids: list[str] | None = None
    wan_in: list[str] | None = None
    vpn_in_ids: list[str] | None = None
    vpn_in: list[str] | None = None


class FirewallRule(BaseModel):
    """A firewall ACL rule as stored in the inventory YAML; (acl_type, name) identifies it."""

    name: str
    acl_type: str | None = Field(None, description="gateway (default) | switch | eap")
    action: str | None = None
    enabled: bool | None = None
    protocols: list[int | str] | None = None
    source_type: str | None = None
    source_vlans: list[int] | None = None
    source_networks: list[str] | None = None
    source_ip_groups: list[str] | None = None
    source_ids: list[str] | None = None
    destination_type: str | None = None
    destination_vlans: list[int] | None = None
    destination_networks: list[str] | None = None
    destination_ip_groups: list[str] | None = None
    destination_ids: list[str] | None = None
    direction: FirewallDirection | None = None
    bidirectional: bool | None = None
    enable_logging: bool | None = None
    binding_type: int | None = None
    custom_acl_ports: list[Any] | None = None
    ether_type: dict[str, Any] | None = None
    mirror: bool | None = None


class EditResult(BaseModel):
    action: Literal["created", "updated", "deleted", "moved"]
    file: str = Field(description="Inventory file that was edited")
    name: str | None = Field(None, description="Name of the deleted or moved object")


class VlanEdit(EditResult):
    item: Vlan | None = Field(None, description="The VLAN after the edit (created/updated)")


class PpskProfileEdit(EditResult):
    item: PpskProfile | None = Field(None, description="The profile after the edit (created/updated)")


class WifiSsidEdit(EditResult):
    item: WifiSsid | None = Field(None, description="The SSID after the edit (created/updated)")


class SwitchPortsEdit(EditResult):
    item: SwitchPortSet | None = Field(None, description="The entry after the edit (created/updated)")


class PortForwardEdit(EditResult):
    item: PortForward | None = Field(None, description="The rule after the edit (created/updated)")


class DeviceEdit(EditResult):
    item: Device | None = Field(None, description="The device after the edit (created/updated)")


class IpGroupEdit(EditResult):
    item: IpGroup | None = Field(None, description="The group after the edit (created/updated)")


class FirewallRuleEdit(EditResult):
    item: FirewallRule | None = Field(None, description="The rule after the edit (created/updated)")


class IpPortGroupEdit(EditResult):
    item: IpPortGroup | None = Field(None, description="The group after the edit (created/updated)")


def edit_model(model: type[BaseModel]) -> type[EditResult]:
    """Edit result of a singleton: `item` is the object after the edit."""
    return create_model(f"{model.__name__}Edit", __base__=EditResult,
                        item=(model | None, Field(None, description="The object after the edit (created/updated)")))


class Pending(BaseModel):
    files: list[str] = Field(description="Inventory files with uncommitted changes")
    diff: str = Field(description="git diff of those files")


class Discarded(BaseModel):
    restored: list[str] = Field(description="Files reverted to the last commit")


class FieldChange(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: Any = Field(alias="from")
    to: Any


class Change(BaseModel):
    action: Literal["create", "update", "delete", "reorder"]
    resource: str = Field(description="Resource type, e.g. vlans | dhcp | ppsk_profiles | wifi_ssids | ip_groups | ip_port_groups | "
                                      "firewall_acl_rules | port_forward")
    name: str = Field(description="Object name; firewall rules: <acl_type>/<name>; reorder: the acl_type")
    id: str | None = Field(None, description="Controller object id (update/delete; the MAC for dhcp, the groupId "
                                              "for IP groups, the network or PPSK profile id)")
    fields: dict[str, FieldChange] | None = Field(None, description="Changed fields (update); reorder: `order`, the "
                                                                    "rule names of the type before and after")
    payload: dict[str, Any] | None = Field(None, description="Controller API body (create/update; ids of "
                                                             "groups and VLANs the same apply creates are "
                                                             "`new:<resource>:<name>`); vlans: the `lanNetwork` "
                                                             "part; reorder: the type and the managed order")


class Plan(BaseModel):
    id: str = Field(description="plan_id for apply; valid for 15 minutes")
    source: Literal["working", "head"] = Field(
        description="working: the inventory files as they are; head: the inventory as committed at git HEAD "
                    "(from POST /rollback)")
    created: float = Field(description="Unix time")
    digest: str = Field(description="Hash of the inventory files the plan was made from")
    resources: list[str] = Field(description="Resources in apply order (dependencies first)")
    changes: list[Change]
    violations: list[str] = Field(description="Guard violations; a plan with any cannot be applied")
    warnings: list[str] = Field(description="Findings worth a look that do not block apply (e.g. a LAN-to-LAN "
                                            "firewall rule without its EAP/switch counterpart)")
    pending_files: list[str] = Field(description="Uncommitted inventory files the plan includes (none for head)")


class GitResult(BaseModel):
    committed: bool
    sha: str | None = None
    files: list[str] | None = None
    warning: str | None = None
    error: str | None = Field(None, description="Commit failed; the next apply retries it")
    reason: str | None = None


class ApplyResult(BaseModel):
    plan_id: str
    source: Literal["working", "head"]
    applied: list[Change]
    duration_s: float
    git: GitResult


class Rollback(BaseModel):
    """Outcome of the automatic rollback after a failed apply: the objects it touched are restored to git HEAD."""

    status: Literal["success", "failed", "unavailable"] = Field(
        description="success: the touched objects match HEAD; failed: they may be partly changed, or the rollback "
                    "was not attempted (see error); "
                    "unavailable: no git, nothing to roll back to")
    applied: list[Change] = Field(description="Changes the rollback made")
    failed: Change | None = Field(None, description="The rollback change that failed")
    error: str | None = Field(None, description="Why the rollback failed or was not attempted")
    warnings: list[str] = Field(default_factory=list, description=(
        "Changes of the failed apply the rollback cannot undo; the status does not cover them (e.g. an IPv6 group "
        "it created: IPv6 groups are never deleted automatically, remove it by hand)"))


class ApplyFailure(Error):
    applied: list[Change] | None = Field(None, description="Changes already made before the failure")
    failed: Change | None = Field(None, description="The change that failed")
    rollback: Rollback | None = Field(None, description="Automatic rollback to git HEAD (not for applying a "
                                                         "rollback plan)")


class Health(BaseModel):
    status: Literal["ok"]


class Uplink(BaseModel):
    device: str | None = Field(None, description="Name (or MAC) of the parent device")
    port: str | None = Field(None, description="Port name on the parent")


class LiveDevice(BaseModel):
    """An adopted or pending network device, as the controller sees it."""

    mac: str
    name: str | None = None
    model: str | None = None
    type: str | None = Field(None, description="gateway | switch | ap")
    status: str = Field(description="connected | disconnected | pending | heartbeat_missed | isolated | unknown")
    ip: str | None = None
    firmware: str | None = None
    uplink: Uplink | None = None
    inventory: str | None = Field(None, description="Inventory device with this MAC")


class ClientLocation(BaseModel):
    """Wired: switch and port. Wireless: ap and ssid."""

    switch: str | None = None
    port: int | None = None
    ap: str | None = None
    ssid: str | None = None


class LiveClient(BaseModel):
    """A client the controller knows. name, hostname and vendor come from the client machine: untrusted."""

    mac: str
    randomized: bool = Field(description="Locally administered (private) MAC; it may change")
    name: str | None = None
    hostname: str | None = None
    ip: str | None = None
    vendor: str | None = None
    vid: int | None = Field(None, description="VLAN id")
    network: str | None = Field(None, description="Network name (wired clients only)")
    online: bool
    last_seen: int | None = Field(None, description="Milliseconds since the epoch")
    location: ClientLocation | None = Field(None, description="null e.g. for a client on a gateway port")
    inventory: str | None = Field(None, description="Inventory device with this MAC")


class Unknown(BaseModel):
    devices: list[LiveDevice]
    clients: list[LiveClient]


class LivePort(BaseModel):
    """A switch port as the controller has it."""

    port: int
    label: str | None = None
    native: str | None = None
    tagged: str | list[str] | None = Field(None, description="none | all | network names")
    poe: bool
    link: bool
    follows_profile: bool = Field(description="VLANs come from the port profile; native and tagged may be stale")
    protected: str | None = Field(None, description="Why only the label of the port may be changed")
