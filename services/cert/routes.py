from datetime import date, timedelta
from typing import Annotated

from fastapi import APIRouter, Body

from .models import CertLookupRequest, CertLookupResponse

router = APIRouter(prefix="/api/cert", tags=["cert"])


def _days(delta: int) -> str:
    """Return an ISO date string relative to today."""
    return (date.today() + timedelta(days=delta)).isoformat()


@router.post("/lookup", response_model=CertLookupResponse)
async def cert_lookup(
    req: Annotated[
        CertLookupRequest,
        Body(
            openapi_examples={
                "valid":    {"summary": "Valid cert",    "value": {"hostname": "api.internal.corp"}},
                "expiring": {"summary": "Expiring soon", "value": {"hostname": "intranet.corp"}},
                "expired":  {"summary": "Expired cert",  "value": {"hostname": "oldportal.corp"}},
                "notfound": {"summary": "Unknown host",  "value": {"hostname": "unknown.corp"}},
            }
        ),
    ],
):
    """
    TODO: Replace mock with real TLS certificate inspection.
    Option 1 – connect and inspect live cert:
        import ssl, socket
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=req.hostname) as s:
            s.connect((req.hostname, 443))
            cert = s.getpeercert()
    Option 2 – query internal PKI (HashiCorp Vault PKI secrets engine):
        import hvac
        client = hvac.Client(url=VAULT_ADDR, token=VAULT_TOKEN)
        certs = client.secrets.pki.list_certificates(mount_point='pki')
    """
    # days_remaining computed fresh each request so the demo never goes stale
    def _cert(valid_from_delta: int, valid_until_delta: int, **kwargs) -> dict:
        until = date.today() + timedelta(days=valid_until_delta)
        from_d = date.today() + timedelta(days=valid_from_delta)
        days_remaining = (until - date.today()).days
        status = "expired" if days_remaining < 0 else "expiring" if days_remaining <= 30 else "valid"
        return {
            "valid_from": from_d.isoformat(),
            "valid_until": until.isoformat(),
            "days_remaining": days_remaining,
            "status": status,
            **kwargs,
        }

    known_certs = {
        "api.internal.corp": _cert(
            valid_from_delta=-182,
            valid_until_delta=183,
            common_name="api.internal.corp",
            sans=[
                {"type": "DNS", "value": "api.internal.corp"},
                {"type": "DNS", "value": "api-v2.internal.corp"},
                {"type": "IP",  "value": "10.0.5.22"},
            ],
            issuer="Internal-CA-G2",
            serial="4A:2B:7C:1D:9E:3F:88:00",
        ),
        "intranet.corp": _cert(
            valid_from_delta=-353,
            valid_until_delta=12,
            common_name="intranet.corp",
            sans=[
                {"type": "DNS", "value": "intranet.corp"},
                {"type": "DNS", "value": "www.intranet.corp"},
            ],
            issuer="Internal-CA-G1",
            serial="1F:00:AA:BC:22:44:DE:01",
        ),
        "oldportal.corp": _cert(
            valid_from_delta=-603,
            valid_until_delta=-238,
            common_name="oldportal.corp",
            sans=[
                {"type": "DNS", "value": "oldportal.corp"},
            ],
            issuer="Internal-CA-G1",
            serial="0E:11:99:DE:F0:02:11:AB",
        ),
    }

    cert = known_certs.get(req.hostname)
    if not cert:
        return {"hostname": req.hostname, "found": False}
    return {"hostname": req.hostname, "found": True, **cert}
