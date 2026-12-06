from typing import Any, Dict, List, Optional


class InventoryError(ValueError):
    """Inventory (YAML) content cannot be mapped to the controller."""


class Change(object):
    """One planned controller operation."""

    def __init__(self, action: str, resource: str, name: str, obj_id: Optional[str] = None,
                 fields: Optional[Dict[str, List[Any]]] = None, payload: Optional[Dict[str, Any]] = None):
        self.action = action  # create | update | delete
        self.resource = resource
        self.name = name
        self.id = obj_id
        self.fields = fields or {}
        self.payload = payload

    def to_dict(self) -> Dict[str, Any]:
        d = {"action": self.action, "resource": self.resource, "name": self.name}  # type: Dict[str, Any]
        if self.id:
            d["id"] = self.id
        if self.fields:
            d["fields"] = {k: {"from": v[0], "to": v[1]} for k, v in self.fields.items()}
        if self.payload is not None:
            d["payload"] = self.payload
        return d

    def __repr__(self) -> str:
        return "Change(%s %s %r)" % (self.action, self.resource, self.name)
