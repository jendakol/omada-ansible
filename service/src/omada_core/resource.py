"""Registry types: inventory collections (edited by the service) and controller resources (planned, applied)."""

from dataclasses import dataclass, field
from typing import Any, Protocol

from .changes import Change
from .client import OmadaClient


@dataclass(frozen=True)
class Collection:
    """A list of named objects under one inventory key."""

    key: str
    file: str                                                # file for the key when the inventory has none yet
    keys: tuple[str, ...]                                    # allowed keys, in the order new objects are written
    defaults: dict[str, Any] = field(default_factory=dict)   # for new objects
    exclusive: dict[str, str] = field(default_factory=dict)  # setting one key drops the other
    unquoted: frozenset[str] = frozenset()                   # string values written without quotes


class Resource(Protocol):
    """One controller object type. `inv` holds plain values of the inventory keys listed in `reads`."""

    name: str
    reads: tuple[str, ...]

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        """Validate without the controller (raises InventoryError); returns guard violations."""
        ...

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        """Changes that bring the controller to the inventory, and guard violations."""
        ...

    def apply(self, client: OmadaClient, changes: list[Change]) -> list[dict[str, Any]]:
        """Run the changes in a safe order; raises ApplyError when a write fails part way."""
        ...
