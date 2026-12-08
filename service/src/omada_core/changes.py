from dataclasses import dataclass, field
from typing import Any, Literal

from .client import OmadaError


class InventoryError(ValueError):
    """Inventory (YAML) content cannot be mapped to the controller."""


@dataclass
class Change:
    """One planned controller operation."""

    action: Literal["create", "update", "delete"]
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
            d["fields"] = {k: {"from": v[0], "to": v[1]} for k, v in self.fields.items()}
        if self.payload is not None:
            d["payload"] = self.payload
        return d


class ApplyError(OmadaError):
    """A write failed part way; `applied` is already on the controller."""

    def __init__(self, cause: OmadaError, applied: list[dict[str, Any]], failed: dict[str, Any]):
        done = ", ".join(f"{c['action']} {c['name']}" for c in applied) or "nothing"
        super().__init__(f"{failed['action']} {failed['name']} failed: {cause} (already applied: {done})",
                         cause.status, cause.error_code)
        self.cause = cause
        self.applied = applied
        self.failed = failed
