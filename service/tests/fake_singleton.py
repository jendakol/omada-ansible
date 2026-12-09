"""A synthetic singleton resource ("tunnel", shaped like wireguard) for the generic singleton machinery."""
import textwrap

from pydantic import BaseModel, ConfigDict, Field

from omada_core.changes import InventoryError
from omada_core.resource import BaseResource, Ref, Singleton
from omada_service.ops import SingletonApi
from omada_service.schemas import WRITE_ONLY

KEY = "tunnel"
PRIVATE = "fake-private-key-0001"
PSK = "fake-psk-0001"
YAML = textwrap.dedent(f"""\
    ---
    # Tunnel (test fixture)

    tunnel:
      enabled: true  # on
      # UDP port
      listen_port: 51820
      subnet: "198.51.100.0/24"
      private_key: "{PRIVATE}"
      peers:
        # laptop
        - name: "laptop"
          device: "server"
          preshared_key: "{PSK}"
          allowed_ips: ["198.51.100.2/32"]

        # phone
        - name: "phone"
          device: "nas"

    # after tunnel
    tunnel_note: 1
    """)

SINGLETON = Singleton(KEY, "tunnel.yml", ("enabled", "listen_port", "subnet", "private_key", "peers"),
                      defaults={"enabled": True}, refs=(Ref("peers.device", "devices"),), label="tunnel")


class Tunnel(BaseResource):
    """Validation hook and guard (allowed_ports) only; nothing on the controller."""

    name = "tunnel"
    reads = (KEY, "devices")

    def check(self, inv, guards):
        t = inv.get(KEY)
        if t is None:
            return []
        port = t.get("listen_port")
        if port is not None and not 1 <= int(port) <= 65535:
            raise InventoryError(f"tunnel: invalid listen_port {port!r}")
        allowed = (guards.get(KEY) or {}).get("allowed_ports")
        return [] if allowed is None or port is None or port in allowed else [f"tunnel: port {port} not allowed"]

    def plan(self, client, inv, guards, cleanup):
        return [], self.check(inv, guards)

    def apply(self, client, changes, ctx):
        return []


class PeerFields(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    device: str | None = Field(None, description="Device name from the devices registry")
    preshared_key: str | None = Field(None, json_schema_extra=WRITE_ONLY)
    allowed_ips: list[str] | None = None


class TunnelFields(BaseModel):
    """Fields of the tunnel; omitted = unchanged, null = remove the key."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    listen_port: int | None = Field(None, description="UDP listen port")
    subnet: str | None = None
    private_key: str | None = Field(None, json_schema_extra=WRITE_ONLY)
    peers: list[PeerFields] | None = None


class Peer(BaseModel):
    name: str
    device: str | None = None
    allowed_ips: list[str] | None = None


class TunnelOut(BaseModel):
    """The tunnel as stored in the inventory (secrets are write-only)."""

    enabled: bool | None = None
    listen_port: int | None = None
    subnet: str | None = None
    peers: list[Peer] | None = None


API = SingletonApi(KEY, "/tunnel", "tunnel", "tunnel", TunnelFields, TunnelOut, "Test stand-in for wireguard.")
