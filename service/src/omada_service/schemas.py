"""Response models of the REST API; they define the published OpenAPI schema (service/openapi.yaml).
Secret fields (passwords, keys) must be write-only: only in request models, marked with WRITE_ONLY."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

WRITE_ONLY = {"writeOnly": True}  # json_schema_extra for secret request fields


class Error(BaseModel):
    detail: str | list[Any] = Field(description="Message, or a list of validation errors for malformed requests")


class PortForward(BaseModel):
    """A port forward rule as stored in the inventory YAML."""

    model_config = ConfigDict(populate_by_name=True)

    name: str
    enabled: bool | None = None
    wan_interfaces: list[str] | None = None
    wan_interface: str | None = None
    interface_wan_port_ids: list[str] | None = None
    virtual_wan_ids: list[str] | None = None
    external_port: str | int | None = None
    forward_device: str | None = None
    forward_ip: str | None = None
    forward_port: str | int | None = None
    protocol: str | None = None
    dmz: bool | None = None
    from_: int | str | None = Field(None, alias="from")
    description: str | None = None


class Device(BaseModel):
    """A device registry entry as stored in the inventory YAML. With ip + network it gets a DHCP reservation."""

    name: str
    mac: str | None = None
    network: str | None = None
    type: str | None = None
    ip: str | None = None
    hostname: str | None = None
    description: str | None = None


class EditResult(BaseModel):
    action: Literal["created", "updated", "deleted"]
    file: str = Field(description="Inventory file that was edited")
    name: str | None = Field(None, description="Name of the deleted object")


class PortForwardEdit(EditResult):
    item: PortForward | None = Field(None, description="The rule after the edit (created/updated)")


class DeviceEdit(EditResult):
    item: Device | None = Field(None, description="The device after the edit (created/updated)")


class Pending(BaseModel):
    files: list[str] = Field(description="Inventory files with uncommitted changes")
    diff: str = Field(description="git diff of those files")


class Discarded(BaseModel):
    restored: list[str] = Field(description="Files reverted to the last commit")


class FieldChange(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: Any = Field(alias="from")
    to: Any


class Change(BaseModel):
    action: Literal["create", "update", "delete"]
    resource: str = Field(description="Resource type: dhcp | port_forward")
    name: str
    id: str | None = Field(None, description="Controller object id (update/delete; the MAC for dhcp)")
    fields: dict[str, FieldChange] | None = Field(None, description="Changed fields (update)")
    payload: dict[str, Any] | None = Field(None, description="Controller API body (create/update)")


class Plan(BaseModel):
    id: str = Field(description="plan_id for apply; valid for 15 minutes")
    created: float = Field(description="Unix time")
    digest: str = Field(description="Hash of the inventory files the plan was made from")
    resources: list[str]
    changes: list[Change]
    violations: list[str] = Field(description="Guard violations; a plan with any cannot be applied")
    pending_files: list[str] = Field(description="Uncommitted inventory files the plan includes")


class GitResult(BaseModel):
    committed: bool
    sha: str | None = None
    files: list[str] | None = None
    warning: str | None = None
    error: str | None = Field(None, description="Commit failed; the next apply retries it")
    reason: str | None = None


class ApplyResult(BaseModel):
    plan_id: str
    applied: list[Change]
    duration_s: float
    git: GitResult


class ApplyFailure(Error):
    applied: list[Change] | None = Field(None, description="Changes already made before the failure")
    failed: Change | None = Field(None, description="The change that failed")


class Health(BaseModel):
    status: Literal["ok"]
