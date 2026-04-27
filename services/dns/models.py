from typing import Literal

from pydantic import BaseModel


class DNSResolveRequest(BaseModel):
    query: str
    record_type: Literal["A", "AAAA", "MX", "CNAME", "PTR", "TXT"] = "A"


class DNSRecord(BaseModel):
    name: str
    type: str
    value: str
    ttl: int


class DNSResolveResponse(BaseModel):
    query: str
    record_type: str
    resolved: bool
    records: list[DNSRecord] = []
    resolver: str
    query_time_ms: int
