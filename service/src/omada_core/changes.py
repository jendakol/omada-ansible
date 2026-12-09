from dataclasses import dataclass, field
from typing import Any, Literal

from .client import OmadaError
from .secrets import is_secret_key, mask


class InventoryError(ValueError):
    """Inventory (YAML) content cannot be mapped to the controller."""


class DanglingReference(InventoryError):
    """An edit would leave a reference to an object that does not exist."""


@dataclass
class Change:
    """One planned controller operation."""

    action: Literal["create", "update", "delete", "reorder"]  # reorder: `fields` holds the order (from/to)
    resource: str
    name: str
    id: str | None = None
    fields: dict[str, list[Any]] = field(default_factory=dict)  # field -> [old, new]
    payload: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"action": self.action, "resource": self.resource, "name": self.name}
        if self.id:
            d["id"] = self.id
        if self.fields:
            d["fields"] = {k: _pair(k, v) for k, v in self.fields.items()}
        if self.payload is not None:
            d["payload"] = mask(self.payload, True)
        return d


def _pair(key: str, v: list[Any]) -> dict[str, Any]:
    """from/to of one field; secrets only as fingerprints, so plans can still be compared."""
    if is_secret_key(key):
        v = [mask({key: x}, True)[key] for x in v]
    else:
        v = [mask(x, True) for x in v]
    return {"from": v[0], "to": v[1]}


class ApplyError(OmadaError):
    """A write failed part way; `applied` is already on the controller."""

    def __init__(self, cause: OmadaError, applied: list[dict[str, Any]], failed: dict[str, Any],
                 rollback: dict[str, Any] | None = None, uncertain: list[dict[str, Any]] | None = None):
        done = ", ".join(f"{c['action']} {c['name']}" for c in applied) or "nothing"
        super().__init__(f"{failed['action']} {failed['name']} failed: {cause} (already applied: {done})",
                         cause.status, cause.error_code)
        self.cause = cause
        self.applied = applied
        self.failed = failed
        self.rollback = rollback  # outcome of the automatic rollback (set by the engine)
        # changes that may have partly happened (default: the failed one); the automatic rollback covers them
        self.uncertain = [failed] if uncertain is None else uncertain

    def __str__(self) -> str:
        text = super().__str__()
        rb = self.rollback
        if rb is None:
            return text
        done = ", ".join(f"{c['action']} {c['name']}" for c in rb["applied"]) or "nothing"
        text += f"; rollback to git HEAD: {rb['status']} (rolled back: {done})"
        text += f": {rb['error']}" if rb["error"] else ""
        return text + "".join(f"; warning: {w}" for w in rb.get("warnings") or [])
