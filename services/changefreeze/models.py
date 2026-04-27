from pydantic import BaseModel


class ChangeFreezeRequest(BaseModel):
    show_past: bool = False


class FreezeWindow(BaseModel):
    id: str
    name: str
    start: str
    end: str
    reason: str
    affected_systems: list[str]
    type: str  # maintenance, release, holiday


class ChangeFreezeResponse(BaseModel):
    windows: list[FreezeWindow]
    count: int
    active_now: bool
    active_window: str | None = None
