"""Write-only secrets: which keys hold one, and masking for logs."""

import re
from typing import Any

SECRET_KEY = re.compile(r"pass|psk|secret|private|token|credential|(^|_)key$", re.I)
MASK = "***"


def mask(value: Any) -> Any:
    """Copy of `value` with every secret-named key's value replaced by MASK."""
    if isinstance(value, dict):
        return {k: MASK if v is not None and SECRET_KEY.search(str(k)) else mask(v) for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v) for v in value]
    return value
