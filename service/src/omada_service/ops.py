"""Operations shared by REST and MCP: scope check + audit around the engine."""

import contextvars
import ipaddress
import json
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator, model_validator

from omada_core import live
from omada_core.changes import ApplyError
from omada_core.dhcp import normalize_mac
from omada_core.engine import Engine
from omada_core.secrets import mask

from . import schemas as sch
from .config import Token

log = logging.getLogger("omada_api")
current_token: contextvars.ContextVar[Token | None] = contextvars.ContextVar("current_token", default=None)


class ScopeError(PermissionError):
    pass


class PortForwardFields(BaseModel):
    """Inventory fields of a port forward rule; omitted = unchanged, null = remove the key."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    external_port: str | None = Field(None, description="Port or range on the WAN side, e.g. '443' or '8000-8010'")
    forward_port: str | None = Field(None, description="Port or range on the internal host")
    protocol: str | None = Field(None, description="tcp | udp | both")
    forward_device: str | None = Field(None, description="Device name from the devices registry")
    forward_ip: str | None = Field(None, description="Internal IP (alternative to forward_device)")
    wan_interfaces: list[str] | None = Field(None, description="WAN port names; omitted = all active WANs")
    wan_interface: str | None = None
    description: str | None = None

    @field_validator("external_port", "forward_port", mode="before")
    @classmethod
    def _port_str(cls, v: Any) -> Any:
        return str(v) if isinstance(v, int) else v


class DeviceFields(BaseModel):
    """Inventory fields of a device; omitted = unchanged, null = remove the key."""

    model_config = ConfigDict(extra="forbid")

    mac: str | None = Field(None, description="MAC address; stored as AA-BB-CC-DD-EE-FF")
    network: str | None = Field(None, description="Network (VLAN) name on the controller")
    type: str | None = Field(None, description="wifi | wired | switch")
    ip: str | None = Field(None, description="Reserved IPv4 address; with network it creates a DHCP reservation")
    hostname: str | None = Field(None, description="Client name on the controller; defaults to the device name")
    description: str | None = None

    @field_validator("mac")
    @classmethod
    def _mac(cls, v: str | None) -> str | None:
        return None if v is None else normalize_mac(v)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        try:
            return None if v is None else str(ipaddress.IPv4Address(v))
        except ValueError:
            raise ValueError("invalid IPv4 address") from None  # ipaddress echoes the input


class VlanFields(BaseModel):
    """Inventory fields of a VLAN (network); omitted = unchanged, null = remove the key. A new VLAN needs id and
    subnet. Other keys of the entry (e.g. `default`) are kept as they are."""

    model_config = ConfigDict(extra="forbid")

    id: StrictInt | None = Field(None, description="VLAN id 1-4094; the controller pairs networks by it, so "
                                                   "changing it creates a new network and deletes the old one")
    subnet: str | None = Field(None, description="IPv4 CIDR, e.g. '192.168.10.0/24'; the gateway is always .1")
    dhcp_enabled: bool | None = Field(None, description="Default true")
    dhcp_range_start: str | None = Field(None, description="Default .1 of the subnet")
    dhcp_range_end: str | None = Field(None, description="Default .254 of the subnet")
    dns_servers: list[str] | None = Field(None, description="One or two DNS servers (manual); omitted = automatic")
    domain: str | None = Field(None, description="Kept in the inventory but not applied (the vlans role ignores it)")
    lease_time: StrictInt | None = Field(None, description="DHCP lease time in minutes, at least 60; default 120")


class PpskEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(description="Entry name, unique within the profile")
    psk: str | None = Field(None, json_schema_extra=sch.WRITE_ONLY,
                            description="Password; write-only. Omitted for an entry of the same name that "
                                        "exists: the stored password is kept")
    vlan: StrictInt | str | None = Field(None, description="VLAN name or number (an inventory VLAN); omitted = "
                                                           "the SSID's default VLAN")


class PpskProfileFields(BaseModel):
    """Inventory fields of a PPSK profile; omitted = unchanged, null = remove the key."""

    model_config = ConfigDict(extra="forbid")

    entries: list[PpskEntry] | None = Field(None, description="Replaced as a whole; entries are matched by name")


class WifiSsidFields(BaseModel):
    """Inventory fields of a Wi-Fi SSID; omitted = unchanged, null = remove the key. A new SSID needs a password
    or a ppsk_profile."""

    model_config = ConfigDict(extra="forbid")

    password: str | None = Field(None, json_schema_extra=sch.WRITE_ONLY,
                                 description="Passphrase, at least 8 characters; write-only. Not used with "
                                             "ppsk_profile (the passwords come from the profile)")
    ppsk_profile: str | None = Field(None, description="Name of a PPSK profile of the inventory")
    vlan: StrictInt | None = Field(None, description="VLAN id (1-4094) of an inventory VLAN; omitted = no fixed VLAN")
    enabled: bool | None = Field(None, description="Default true")
    broadcast_ssid: bool | None = Field(None, description="Default true; false hides the SSID")
    guest_network: bool | None = Field(None, description="Guest network isolation; default true with a "
                                                         "ppsk_profile, else false")
    mac_based_vlan: bool | None = Field(None, description="Not implemented: the SSID then gets no fixed VLAN")
    security: str | None = Field(None, description="Kept in the inventory but not applied (the role always writes "
                                                   "PPSK or the same personal mode)")
    band: str | None = Field(None, description="Kept but not applied (the role writes 2.4+5 GHz for PPSK, "
                                              "else 2.4+5+6 GHz)")
    default_network: str | None = Field(None, description="Kept but not applied (the role ignores it)")


class MulticastFields(BaseModel):
    """Inventory fields of the mDNS forwarding; omitted = unchanged, null = remove the key. Lists are replaced
    as a whole."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = Field(None, description="false: nothing is applied and the controller's rule stays")
    rule_name: str | None = Field(None, description="Name of the rule on the controller; default 'mDNS forward'")
    service_networks: list[str] | None = Field(None, description="VLAN names (of the inventory) where the services "
                                                                 "are, e.g. IoT")
    client_networks: list[str] | None = Field(None, description="VLAN names where the clients are, e.g. Trusted")
    profile_ids: list[str] | None = Field(None, description="Service profile ids; default buildIn-1 .. buildIn-10")


class IpEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str = Field(description="IPv4 address")
    mask: int = Field(description="Prefix length 1-32")
    description: str | None = None


class IpGroupFields(BaseModel):
    """Inventory fields of an IP group; omitted = unchanged, null = remove the key. Lists are replaced as a whole
    and keep their order (the controller compares them in order)."""

    model_config = ConfigDict(extra="forbid")

    description: str | None = Field(None, description="Write-only on the controller: a change alone is not applied")
    devices: list[str] | None = Field(None, description="Device names from the devices registry (their ip as /32)")
    addresses: list[str] | None = Field(None, description="IPv4 CIDRs, e.g. '198.51.100.0/24'")
    ip_list: list[IpEntry] | None = Field(None, description="Explicit entries; replaces devices and addresses")
    ipv6_addresses: list[str] | None = Field(None, description="IPv6 CIDRs; makes an IPv6 group (no IPv4 entries)")


class IpPortGroupFields(BaseModel):
    """Inventory fields of an IP-Port group; omitted = unchanged, null = remove the key."""

    model_config = ConfigDict(extra="forbid")

    description: str | None = Field(None, description="Write-only on the controller: a change alone is not applied")
    devices: list[str] | None = Field(None, description="Device names from the devices registry (their ip as /32)")
    addresses: list[str] | None = Field(None, description="IPv4 CIDRs")
    ip_list: list[IpEntry] | None = Field(None, description="Explicit entries; replaces devices and addresses")
    ports: list[int | str] | None = Field(None, description="Ports or ranges ('8000-8080'), at least one; order is kept")


AclType = Literal["gateway", "switch", "eap"]
POSITION = ("Where the rule goes among the rules of its acl_type (their order is the controller's evaluation order): "
            "first, last, before:<name> or after:<name>")
SideType = Literal["network", "ip_group", "ip_address_group", "ip_port_group"]


class Direction(BaseModel):
    """Gateway traffic direction (sent for every type; switch and EAP rules ignore it)."""

    model_config = ConfigDict(extra="forbid")

    lan_to_lan: bool | None = Field(None, description="Default true")
    lan_to_wan: bool | None = Field(None, description="Default false; with lan_to_lan false: a LAN-to-WAN rule "
                                                       "(both true is refused for gateway rules)")
    wan_in_ids: list[str] | None = Field(None, description="WAN port UUIDs (WAN-in rules)")
    vpn_in_ids: list[str] | None = None


class EtherType(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enable: bool
    value: str | None = Field(None, pattern=r"^[0-9A-Fa-f]{4}$", description="4 hex digits, e.g. 0800; required "
                                                                            "when enable is true")

    @model_validator(mode="after")
    def _value_when_enabled(self) -> "EtherType":
        if self.enable and self.value is None:
            raise ValueError("value is required when enable is true")
        return self


class FirewallRuleFields(BaseModel):
    """Inventory fields of a firewall ACL rule; omitted = unchanged, null = remove the key. Lists are replaced as a
    whole. `position` is not stored: it places the rule in the inventory list."""

    model_config = ConfigDict(extra="forbid")

    position: str | None = Field(None, description=POSITION + "; required for a new rule, moves an existing one")
    action: Literal["allow", "accept", "permit", "deny", "drop", "reject"] | None = Field(None, description="Default deny")
    enabled: bool | None = None
    protocols: list[int | str] | None = Field(None, description="Names (all, tcp, udp, icmp, ...) or IP protocol "
                                                                "numbers; default [all]; order is kept")
    source_type: SideType | None = Field(None, description="Default network. ip_group: an IP group or IP-Port group "
                                                           "by name; ip_address_group / ip_port_group force the kind")
    source_vlans: list[int] | None = Field(None, description="VLAN ids of controller networks (source_type network)")
    source_networks: list[str] | None = Field(None, description="Network names (instead of source_vlans)")
    source_ip_groups: list[str] | None = Field(None, description="Group names of the inventory, all of one kind")
    source_ids: list[str] | None = Field(None, description="Raw group ids (only with ip_address_group/ip_port_group)")
    destination_type: Literal["network", "ip_group", "ip_address_group", "ip_port_group",
                              "gateway_management"] | None = Field(
        None, description="As source_type, plus gateway_management; omitted on a LAN-to-WAN rule: IPGroup_Any")
    destination_vlans: list[int] | None = None
    destination_networks: list[str] | None = None
    destination_ip_groups: list[str] | None = None
    destination_ids: list[str] | None = None
    direction: Direction | None = Field(None, description="Replaced as a whole by an edit")
    bidirectional: bool | None = Field(None, description="Only false is accepted (write an explicit reverse rule)")
    enable_logging: bool | None = Field(None, description="syslog")
    binding_type: Literal[0, 1] | None = Field(None, description="Switch only; cannot be changed after creation "
                                                                  "(refused by the controller at apply); 1 needs "
                                                                  "custom_acl_ports")
    custom_acl_ports: list[StrictInt | str | dict[str, StrictInt | float | StrictBool | str | None]] | None = Field(
        None, description="Switch only; port ids (strings or numbers) or flat mappings, passed to the controller "
                          "as they are")
    ether_type: EtherType | None = Field(None, description="Switch only")
    mirror: bool | None = Field(None, description="false: no warning when this LAN-to-LAN EAP/switch rule has no "
                                                  "counterpart in the other type (default true; never sent)")


class SwitchPort(BaseModel):
    """One port; omitted fields stay, null stops managing a field."""

    model_config = ConfigDict(extra="forbid")

    port: StrictInt = Field(ge=1)
    label: str | None = Field(None, description="Port name on the controller")
    native: str | None = Field(None, description="Untagged network name")
    tagged: Literal["none", "all"] | list[str] | None = Field(
        None, description="none: access port; all: trunk of every network; a list: custom trunk of these networks")
    poe: StrictBool | None = None
    remove: StrictBool | None = Field(None, description="true: drop the port from the inventory (nothing is reset)")


class SwitchPortsFields(BaseModel):
    """Ports are merged by number; unlisted ports of the entry stay as they are."""

    model_config = ConfigDict(extra="forbid")

    ports: list[SwitchPort]


@dataclass(frozen=True)
class SingletonApi:
    """REST + MCP of a singleton (one mapping under an inventory key): GET/PUT/PATCH/DELETE `path` and the MCP
    tools get_<tool>, set_<tool> (replace=true for PUT), reset_<tool>. Registered in SINGLETONS."""

    key: str                  # engine singleton key (engine.SINGLETONS)
    path: str                 # REST path, e.g. "/wireguard"
    tool: str                 # operation id / MCP tool suffix, e.g. "wireguard"
    label: str                # in descriptions, e.g. "WireGuard VPN"
    fields: type[BaseModel]   # request model: all fields optional, extra="forbid", secrets WRITE_ONLY
    model: type[BaseModel]    # response model (schemas.py), without secret fields
    description: str = ""     # added to the REST and MCP descriptions


SINGLETONS: list[SingletonApi] = [
    SingletonApi("multicast_forwarding", "/multicast-forwarding", "multicast_forwarding", "mDNS forwarding",
                 MulticastFields, sch.Multicast,
                 "One gateway rule, found by `rule_name`: apply creates it or updates it when it differs; it is "
                 "never deleted (not by cleanup, `enabled: false` or reset)."),
]


class Ops:
    def __init__(self, engine: Engine, audit_path: str | None = None):
        self.engine = engine
        self.audit_path = audit_path
        self._audit_lock = threading.Lock()
        if isinstance(engine, Engine):
            engine.audit_hook = self._engine_event

    def _audit(self, who: str, action: str, args: dict[str, Any], outcome: str, detail: Any = None) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "token": who, "action": action, "args": mask(args),
               "outcome": outcome}
        if detail is not None:
            rec["detail"] = self.scrub_obj(mask(detail))
        line = json.dumps(rec, default=str)
        log.info(line)
        if self.audit_path:
            with self._audit_lock, open(self.audit_path, "a") as f:
                f.write(line + "\n")

    def _engine_event(self, action: str, outcome: str, detail: Any) -> None:
        """Audit record for something the engine did on its own (the automatic rollback)."""
        tok = current_token.get()
        self._audit(tok.name if tok else "-", action, {}, outcome, detail)

    def scrub(self, text: str) -> str:
        return self.engine.scrub(text) if self.engine else text

    def scrub_obj(self, value: Any) -> Any:
        return self.engine.scrub_obj(value) if self.engine else value

    def require(self, scope: str, action: str, args: dict[str, Any] | None = None) -> Token:
        """The current token if it has `scope`; else audits the denial and raises ScopeError."""
        tok = current_token.get()
        if tok is None or scope not in tok.scopes:
            self._audit(tok.name if tok else "-", action, args or {}, "denied")
            raise ScopeError(f"token lacks the {scope} scope")
        return tok

    def _run(self, scope: str, action: str, args: dict[str, Any], fn: Callable[[], Any], audit: bool = True) -> Any:
        tok = self.require(scope, action, args)
        try:
            result = fn()
        except Exception as e:
            if audit:
                self._audit(tok.name, action, args, "error", _failure(e))
            raise
        if audit:
            self._audit(tok.name, action, args, "ok", _summary(result))
        return result

    def list_items(self, action: str, key: str) -> list[dict[str, Any]]:
        return self._run("read", action, {}, lambda: self.engine.list_items(key), audit=False)

    def pending(self) -> dict[str, Any]:
        return self._run("read", "pending", {}, self.engine.pending, audit=False)

    def live(self, action: str, view: Callable[..., Any], *args: Any) -> Any:
        """A view (live.devices / clients / unknown) of the cached controller snapshot."""
        return self._run("read", action, {}, lambda: view(*self.engine.live.read(), *args), audit=False)

    def live_ports(self, switch: str) -> list[dict[str, Any]]:
        return self._run("read", "list_live_ports", {}, lambda: self.engine.live_ports(switch), audit=False)

    def set_switch_ports(self, name: str, fields: SwitchPortsFields) -> dict[str, Any]:
        ports = fields.model_dump(exclude_unset=True)["ports"]
        return self._run("edit", "set_switch_ports", {"name": name, "ports": ports},
                         lambda: self.engine.set_switch_ports(name, ports))

    def upsert(self, action: str, key: str, name: str, fields: BaseModel, scope: str | None = None) -> dict[str, Any]:
        patch = fields.model_dump(exclude_unset=True)
        position = patch.pop("position", None)
        args = {"name": name, "fields": patch} | _scoped(scope, position=position)
        return self._run("edit", action, args,
                         lambda: self.engine.upsert(key, name, patch, **_scoped(scope, position=position)))

    def delete(self, action: str, key: str, name: str, scope: str | None = None) -> dict[str, Any]:
        return self._run("edit", action, {"name": name} | _scoped(scope),
                         lambda: self.engine.delete(key, name, **_scoped(scope)))

    def move(self, action: str, key: str, name: str, position: str, scope: str | None = None) -> dict[str, Any]:
        return self._run("edit", action, {"name": name, "position": position} | _scoped(scope),
                         lambda: self.engine.move(key, name, position, **_scoped(scope)))

    def get_object(self, action: str, key: str) -> dict[str, Any]:
        return self._run("read", action, {}, lambda: self.engine.get_object(key), audit=False)

    def set_object(self, action: str, key: str, fields: BaseModel, replace: bool = False) -> dict[str, Any]:
        patch = fields.model_dump(exclude_unset=True)
        return self._run("edit", action, {"fields": patch, "replace": replace},
                         lambda: self.engine.set_object(key, patch, replace))

    def reset_object(self, action: str, key: str) -> dict[str, Any]:
        return self._run("edit", action, {}, lambda: self.engine.reset_object(key))

    def discard(self) -> dict[str, Any]:
        return self._run("edit", "discard", {}, self.engine.discard)

    def plan(self) -> dict[str, Any]:
        return self._run("read", "plan", {}, self.engine.plan)

    def rollback(self) -> dict[str, Any]:
        """Plan restoring the controller to the inventory at git HEAD (apply it with apply)."""
        return self._run("read", "rollback", {}, self.engine.rollback_plan)

    def apply(self, plan_id: str, message: str | None = None) -> dict[str, Any]:
        return self._run("apply", "apply", {"plan_id": plan_id, "message": message},
                         lambda: self.engine.apply(plan_id, message))


def _scoped(scope: str | None, **kw: Any) -> dict[str, Any]:
    """Engine keyword arguments; omitted when unset (engines without scopes keep working)."""
    return {k: v for k, v in {"scope": scope, **kw}.items() if v is not None}


def _failure(e: Exception) -> Any:
    """Audit detail of a failed operation; a failed apply also records what was applied and the rollback."""
    text = f"{type(e).__name__}: {e}"
    if not isinstance(e, ApplyError):
        return text
    names = lambda items: [(c["action"], c["name"]) for c in items or []]  # noqa: E731
    rb = e.rollback and {"status": e.rollback["status"], "applied": names(e.rollback["applied"]),
                         "failed": e.rollback["failed"] and e.rollback["failed"]["name"], "error": e.rollback["error"],
                         "warnings": e.rollback.get("warnings") or []}
    return {"error": text, "applied": names(e.applied), "failed": e.failed["name"], "rollback": rb}


def _summary(result: Any) -> Any:
    if isinstance(result, dict):
        if "applied" in result:
            return {"applied": [(c["action"], c["name"]) for c in result["applied"]], "git": result.get("git"),
                    "source": result.get("source")}
        if "changes" in result:
            return {"plan_id": result["id"], "source": result.get("source"),
                    "changes": [(c["action"], c["name"]) for c in result["changes"]]}
        return {k: v for k, v in result.items() if k in ("action", "file", "name", "restored")}
    return None
