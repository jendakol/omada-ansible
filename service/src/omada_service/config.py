from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ruamel.yaml import YAML

SCOPES = ("read", "edit", "apply")


@dataclass
class Token:
    name: str
    sha256: str
    scopes: List[str]


@dataclass
class Config:
    inventory_dir: str
    tokens: List[Token]
    controller: Dict[str, Any] = field(default_factory=dict)
    guards: Dict[str, Any] = field(default_factory=dict)
    git_enabled: bool = True
    git_author_name: Optional[str] = None
    git_author_email: Optional[str] = None
    audit_log: Optional[str] = None

    def authenticate(self, presented: str) -> Optional[Token]:
        digest = hashlib.sha256(presented.encode()).hexdigest()
        for t in self.tokens:
            if hmac.compare_digest(t.sha256, digest):
                return t
        return None


def load(path: Optional[str] = None) -> Config:
    path = path or os.environ.get("OMADA_API_CONFIG", "/config/omada-api.yml")
    with open(path) as f:
        raw = YAML(typ="safe").load(f) or {}
    tokens = []
    for t in raw.get("tokens") or []:
        bad = set(t.get("scopes") or []) - set(SCOPES)
        if bad:
            raise ValueError("token %s: unknown scopes %s" % (t.get("name"), sorted(bad)))
        tokens.append(Token(t["name"], t["sha256"].lower(), list(t.get("scopes") or [])))
    if not tokens:
        raise ValueError("no tokens configured")
    git = raw.get("git") or {}
    return Config(
        inventory_dir=raw["inventory_dir"],
        tokens=tokens,
        controller=raw.get("controller") or {},
        guards=raw.get("guards") or {},
        git_enabled=bool(git.get("enabled", True)),
        git_author_name=git.get("author_name"),
        git_author_email=git.get("author_email"),
        audit_log=raw.get("audit_log"),
    )
