from typing import Annotated

from fastapi import APIRouter, Body

from .models import DNSResolveRequest, DNSResolveResponse

router = APIRouter(prefix="/api/dns", tags=["dns"])


@router.post("/resolve", response_model=DNSResolveResponse)
async def dns_resolve(
    req: Annotated[
        DNSResolveRequest,
        Body(
            openapi_examples={
                "a_record":   {"summary": "A record",         "value": {"query": "api.internal.corp", "record_type": "A"}},
                "mx_record":  {"summary": "MX record",        "value": {"query": "corp",              "record_type": "MX"}},
                "ptr_record": {"summary": "Reverse PTR",      "value": {"query": "10.0.5.22",         "record_type": "PTR"}},
                "cname":      {"summary": "CNAME resolution", "value": {"query": "www.internal.corp", "record_type": "CNAME"}},
                "nxdomain":   {"summary": "NXDOMAIN",         "value": {"query": "ghost.corp",        "record_type": "A"}},
            }
        ),
    ],
):
    """
    TODO: Replace mock with real DNS resolution via dnspython.
    Option 1 – system resolver:
        import dns.resolver
        answers = dns.resolver.resolve(req.query, req.record_type)
    Option 2 – query internal DNS server directly:
        resolver = dns.resolver.Resolver()
        resolver.nameservers = [INTERNAL_DNS_SERVER]
        answers = resolver.resolve(req.query, req.record_type)
    """
    mock_records: dict[tuple[str, str], list[dict]] = {
        ("api.internal.corp", "A"): [
            {"name": "api.internal.corp", "type": "A", "value": "10.0.5.22", "ttl": 300},
        ],
        ("www.internal.corp", "CNAME"): [
            {"name": "www.internal.corp", "type": "CNAME", "value": "api.internal.corp", "ttl": 3600},
            {"name": "api.internal.corp", "type": "A",     "value": "10.0.5.22",         "ttl": 300},
        ],
        ("corp", "MX"): [
            {"name": "corp", "type": "MX", "value": "10 mail1.corp", "ttl": 3600},
            {"name": "corp", "type": "MX", "value": "20 mail2.corp", "ttl": 3600},
        ],
        ("10.0.5.22", "PTR"): [
            {"name": "22.5.0.10.in-addr.arpa", "type": "PTR", "value": "api.internal.corp", "ttl": 600},
        ],
        ("db.internal.corp", "A"): [
            {"name": "db.internal.corp", "type": "A", "value": "10.0.6.10", "ttl": 300},
        ],
    }
    records = mock_records.get((req.query, req.record_type), [])
    return {
        "query": req.query,
        "record_type": req.record_type,
        "resolved": len(records) > 0,
        "records": records,
        "resolver": "10.0.0.53",
        "query_time_ms": 4 if records else 2,
    }
