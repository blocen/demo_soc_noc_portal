from pydantic import BaseModel


class CertLookupRequest(BaseModel):
    hostname: str


class CertSAN(BaseModel):
    type: str   # DNS, IP
    value: str


class CertLookupResponse(BaseModel):
    hostname: str
    found: bool
    common_name: str | None = None
    sans: list[CertSAN] = []
    issuer: str | None = None
    valid_from: str | None = None
    valid_until: str | None = None
    days_remaining: int | None = None
    serial: str | None = None
    status: str | None = None  # valid, expiring, expired
