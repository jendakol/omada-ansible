"""Registry types: inventory collections (edited by the service) and controller resources (planned, applied)."""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from .changes import Change
from .client import OmadaClient, OmadaError


@dataclass(frozen=True)
class Ref:
    """Field `field` of each object names objects (a string or a list of strings) of the collection `target`.
    A dotted field walks nested dicts and lists: "peers.device" is `device` of every item of `peers`.
    `by` lists the target fields a value may match, compared as strings: ("id",) for VLAN ids (ACL
    source_vlans), ("id", "name") when either form is accepted (PPSK entries.vlan)."""

    field: str
    target: str  # inventory key of the referenced list (never a Singleton)
    also: tuple[str, ...] = ()  # further lists: a name may be in any of them (e.g. IP groups or IP-Port groups)
    by: tuple[str, ...] = ("name",)
    literals: tuple[str, ...] = ()  # values that are not names of the inventory

    def idents(self, obj: dict[str, Any]) -> set[str]:
        """The values by which `obj` (of a target list) can be referenced."""
        return {str(obj[f]) for f in self.by if obj.get(f) is not None}

    @property
    def targets(self) -> tuple[str, ...]:
        return (self.target, *self.also)


@dataclass(frozen=True)
class Collection:
    """A list of named objects under one inventory key."""

    key: str
    file: str                                                # file for the key when the inventory has none yet
    keys: tuple[str, ...]                                    # allowed keys, in the order new objects are written
    defaults: dict[str, Any] = field(default_factory=dict)   # for new objects
    exclusive: dict[str, str] = field(default_factory=dict)  # setting one key drops the other
    unquoted: frozenset[str] = frozenset()                   # string values written without quotes
    refs: tuple[Ref, ...] = ()                               # references to other collections
    label: str = ""                                          # singular name in messages (default: the key)
    # Objects are identified by (scope field, name) instead of the name alone (e.g. ACLs: names are unique per
    # acl_type); a missing scope field means scope_default. The scope of an object cannot be changed.
    scope: str = ""
    scope_default: str = ""
    # The list order matters (within a scope): a new object needs a position, objects can be moved.
    positioned: bool = False

    def scope_of(self, obj: dict[str, Any]) -> str:
        return str(obj.get(self.scope) or self.scope_default).lower() if self.scope else ""


@dataclass(frozen=True)
class Singleton:
    """One mapping under one inventory key (e.g. multicast_forwarding, wireguard), not a list of named objects."""

    key: str
    file: str                                                # file for the key when the inventory has none yet
    keys: tuple[str, ...]                                    # top-level keys, in the order new ones are written
    defaults: dict[str, Any] = field(default_factory=dict)   # when the key is created
    exclusive: dict[str, str] = field(default_factory=dict)  # setting one key drops the other
    unquoted: frozenset[str] = frozenset()                   # string values written without quotes (any depth)
    refs: tuple[Ref, ...] = ()                               # references to collections (dotted paths allowed)
    label: str = ""                                          # name in messages (default: the key)


# -- networks of dependents (dhcp, firewall, ...) ------------------------------

VLANS_KEY = "vlans"  # inventory key and resource name of the VLANs
DEFAULT_SUFFIX = re.compile(r"\(Default\)$")  # the controller names the primary network "LAN(Default)"
RESOURCES_KEY = "_resources"  # in the plan's inventory view: names of the registered resources
NEW = "new:"  # id placeholder of an object the same apply creates: "new:<resource>:<name>"


def placeholder(resource: str, name: str) -> str:
    return f"{NEW}{resource}:{name}"


def resolve_id(value: Any, ctx: "ApplyContext") -> Any:
    """A placeholder -> the controller id of the object created earlier in the apply; anything else as it is."""
    if isinstance(value, str) and value.startswith(NEW):
        return ctx.id_of(*value[len(NEW):].split(":", 1))
    return value


def gateway_subnet(subnet: str) -> str:
    """The gateway is always .1 of the subnet: "192.168.10.0/24" -> "192.168.10.1/24" (the vlans role)."""
    net, _, bits = subnet.partition("/")
    return f"{net.rsplit('.', 1)[0]}.1/{bits}"


def default_dhcp_range(subnet: str) -> tuple[str, str]:
    """DHCP range without dhcp_range_start/end: .1 - .254 of the subnet's /24 prefix (the vlans role)."""
    prefix = subnet.partition("/")[0].rsplit(".", 1)[0]
    return f"{prefix}.1", f"{prefix}.254"


def _ip_int(value: Any) -> int | None:
    try:
        return int(ipaddress.IPv4Address(str(value)))
    except ValueError:
        return None


def networks_for_plan(live: list[dict[str, Any]], inv: dict[str, Any]) -> list[dict[str, Any]]:
    """Controller networks plus the inventory VLANs the plan creates, as dependents resolve them (by name or
    VLAN id). Matching is by VLAN id (as the controller pairs them): a live network the inventory names
    differently is also found by the inventory name; a missing one is added with the placeholder id of the
    `vlans` resource and the DHCP range of the inventory. Without a registered `vlans` resource only the
    controller counts (an unknown VLAN is then an error at plan time, not at apply)."""
    out = list(live)
    vlans = inv.get(VLANS_KEY)
    if VLANS_KEY not in (inv.get(RESOURCES_KEY) or ()) or not isinstance(vlans, list):
        return out
    by_id = {str(n.get("vlan")): n for n in live if n.get("vlan") is not None}
    for v in vlans:
        if not isinstance(v, dict) or not v.get("name") or v.get("id") is None:
            continue
        have = by_id.get(str(v["id"]))
        if have is not None:
            if have.get("name") != v["name"]:
                out.append({**have, "name": v["name"]})
            continue
        default = default_dhcp_range(v["subnet"]) if isinstance(v.get("subnet"), str) else (None, None)
        start = _ip_int(v.get("dhcp_range_start", default[0]))
        end = _ip_int(v.get("dhcp_range_end", default[1]))
        dhcp = {"ipRangeStart": start, "ipRangeEnd": end} if v.get("dhcp_enabled", True) and start and end else {}
        out.append({"id": placeholder(VLANS_KEY, str(v["name"])), "name": str(v["name"]), "vlan": v["id"],
                    "dhcpSettings": dhcp})
    return out


class ApplyContext:
    """Per-apply state: lets a resource resolve the controller id of an object by (resource, name).
    Plans keep references as names; ids are looked up here, including objects created earlier in the same apply."""

    def __init__(self, client: OmadaClient, resources: "list[Resource]", rollback: bool = False):
        self.client = client
        # automatic rollback: the changes are a subset of a plan (e.g. a reorder without the creates it expects)
        self.rollback = rollback
        self._resources = {r.name: r for r in resources}
        self._ids: dict[str, dict[str, str]] = {}

    def remember(self, resource: str, name: str, obj_id: str | None) -> None:
        if obj_id:
            self._ids.setdefault(resource, {})[name] = obj_id

    def invalidate(self, resource: str) -> None:
        self._ids.pop(resource, None)

    def id_of(self, resource: str, name: str) -> str:
        """Controller id of the object; raises OmadaError when it does not exist."""
        if name not in self._ids.get(resource, {}):
            res = self._resources.get(resource)
            listing = getattr(res, "ids", None)
            if listing is None:
                raise OmadaError(f"{resource} {name!r}: no id known")
            self._ids[resource] = {**listing(self.client), **self._ids.get(resource, {})}
        try:
            return self._ids[resource][name]
        except KeyError:
            raise OmadaError(f"{resource} {name!r} does not exist on the controller") from None


class BaseResource:
    """Defaults for the ordering declarations of a Resource."""

    # Resources whose objects this one refers to; they are created/updated first. Deletes run in the reverse order.
    requires: tuple[str, ...] = ()
    # True: deletes run together with the creates/updates of this resource (apply orders them itself, e.g. to free
    # an IP before it is reused); False: deletes wait until every resource has been created/updated.
    # Not allowed for a resource that others require (see ordered).
    inline_deletes: bool = False


def ordered(resources: "list[Resource]") -> "list[Resource]":
    """Dependency order (requires first); ties keep the list order. Raises ValueError on unknown names, cycles and
    a resource with inline_deletes that another one requires."""
    by_name = {r.name: r for r in resources}
    if len(by_name) != len(resources):
        raise ValueError("duplicate resource names")
    done: list[Resource] = []
    seen: set[str] = set()

    def visit(r: "Resource", path: tuple[str, ...]) -> None:
        if r.name in seen:
            return
        if r.name in path:
            raise ValueError(f"resource dependency cycle: {' -> '.join(path + (r.name,))}")
        for dep in getattr(r, "requires", ()):
            if dep not in by_name:
                raise ValueError(f"resource {r.name!r} requires unknown resource {dep!r}")
            if getattr(by_name[dep], "inline_deletes", False):
                # its deletes would run before the dependents stop using the deleted objects
                raise ValueError(f"resource {r.name!r} requires {dep!r}, which has inline_deletes")
            visit(by_name[dep], path + (r.name,))
        seen.add(r.name)
        done.append(r)

    for r in resources:
        visit(r, ())
    return done


class Resource(Protocol):
    """One controller object type. `inv` holds plain values of the inventory keys listed in `reads`.
    Optional (see BaseResource): `requires`, `inline_deletes`; `ids(client) -> {name: id}` for ApplyContext;
    `warnings(inv) -> list[str]`: non-blocking findings shown in the plan (unlike violations);
    `rollback_leftovers(head_inv, created) -> list[str]`: creates of a failed apply (change dicts) that the
    automatic rollback cannot undo, reported as rollback warnings."""

    name: str
    reads: tuple[str, ...]

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        """Validate without the controller (raises InventoryError); returns guard violations."""
        ...

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        """Changes that bring the controller to the inventory, and guard violations."""
        ...

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        """Run the changes (the engine passes creates/updates, and deletes unless they are deferred) in a safe
        order; raises ApplyError when a write fails part way."""
        ...
