from typing import Literal

from pydantic import BaseModel, Field


class LogRequest(BaseModel):
    type: Literal["vpn", "dns", "auth"]
    target: str  # username or hostname
    days: int = Field(default=7, ge=1, le=365)


class LogEntry(BaseModel):
    ts: str
    event: str
    user: str | None = None
    src_ip: str | None = None
    status: str | None = None
    host: str | None = None
    query: str | None = None
    response: str | None = None


class LogResponse(BaseModel):
    type: str
    target: str
    days: int
    count: int
    entries: list[LogEntry]
    query_logged: bool
