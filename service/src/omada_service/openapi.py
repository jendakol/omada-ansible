"""Print the OpenAPI schema of the REST API as YAML: python -m omada_service.openapi > openapi.yaml"""

import io
import json
import sys
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.scalarstring import LiteralScalarString

from .app import create_app
from .config import Config

TOP = ("openapi", "info", "servers", "paths", "components")


def schema(singletons: list | None = None) -> dict:
    app = create_app(Config(inventory_dir=".", tokens=[], git_enabled=False), engine=object(),  # type: ignore[arg-type]
                     singletons=singletons)
    return app.app.openapi()


def _readable(v: Any) -> Any:
    """Multi-line strings as literal blocks."""
    if isinstance(v, dict):
        return {k: _readable(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_readable(x) for x in v]
    return LiteralScalarString(v) if isinstance(v, str) and "\n" in v else v


def render() -> str:
    yaml = YAML()  # round-trip dumper keeps key order
    yaml.width = 120
    data = json.loads(json.dumps(schema(), sort_keys=True))  # sorted, plain types
    data = {k: data[k] for k in (*TOP, *(k for k in data if k not in TOP)) if k in data}
    out = io.StringIO()
    yaml.dump(_readable(data), out)
    return out.getvalue()


if __name__ == "__main__":
    sys.stdout.write(render())
