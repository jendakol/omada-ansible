"""Print the OpenAPI schema of the REST API: python -m omada_service.openapi > openapi.json"""

import json
import sys

from .app import create_app
from .config import Config


def schema() -> dict:
    app = create_app(Config(inventory_dir=".", tokens=[], git_enabled=False), engine=object())  # type: ignore[arg-type]
    return app.app.openapi()


def render() -> str:
    return json.dumps(schema(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render())
