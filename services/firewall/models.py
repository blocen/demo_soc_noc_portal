from typing import Literal

from pydantic import BaseModel, Field


class RuleRef(BaseModel):
    name: str
    action: str


class ConnectivityRequest(BaseModel):
    src: str
    dst: str
    port: int = Field(gt=0, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"


class ConnectivityResponse(BaseModel):
    src: str
    dst: str
    port: int
    protocol: str
    action: str
    rule_name: str
    zone_src: str
    zone_dst: str
    checked_at: str



class ObjectLookupRequest(BaseModel):
    query: str  # IP or hostname


class ObjectLookupResponse(BaseModel):
    query: str
    found: bool
    object_name: str | None = None
    address: str | None = None
    groups: list[str] = []
    rules_referencing: list[RuleRef] = []
    owner: str | None = None
    last_seen: str | None = None



class GroupLookupRequest(BaseModel):
    group_name: str


class GroupMember(BaseModel):
    name: str
    type: str
    value: str


class GroupLookupResponse(BaseModel):
    group_name: str
    found: bool
    type: str | None = None
    description: str | None = None
    tags: list[str] = []
    members: list[GroupMember] = []
    rules_referencing: list[RuleRef] = []
    member_count: int = 0
    parent_groups: list[str] = []
