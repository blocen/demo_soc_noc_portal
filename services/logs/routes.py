from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Body

from .models import LogRequest, LogResponse

router = APIRouter(prefix="/api/logs", tags=["logs"])


@router.post("/query", response_model=LogResponse)
async def query_logs(
    req: Annotated[
        LogRequest,
        Body(
            openapi_examples={
                "vpn":  {"summary": "VPN logins – last 7 days",      "value": {"type": "vpn",  "target": "max.muster", "days": 7}},
                "auth": {"summary": "AD auth failures – last day",    "value": {"type": "auth", "target": "jane.doe",   "days": 1}},
                "dns":  {"summary": "DNS queries – last 30 days",     "value": {"type": "dns",  "target": "host-db-01", "days": 30}},
            }
        ),
    ],
):
    """
    TODO: Replace mock with real Splunk/Elastic saved search call.
    Example for Splunk:
        client = splunklib.client.connect(host=SPLUNK_HOST, token=SPLUNK_TOKEN)
        job = client.jobs.create(f'search index=vpn user={req.target} earliest=-{req.days}d')
    """
    # --- MOCK ---
    def _ts(days_ago: int, hour: int, minute: int, second: int = 0) -> str:
        dt = (datetime.now() - timedelta(days=days_ago)).replace(
            hour=hour, minute=minute, second=second, microsecond=0
        )
        return dt.strftime("%Y-%m-%d %H:%M:%S")

    templates = {
        "vpn": [
            {"ts": _ts(0, 8, 12, 1),  "event": "VPN connect",    "user": req.target, "src_ip": "85.x.x.x", "status": "success"},
            {"ts": _ts(0, 17, 45, 33),"event": "VPN disconnect",  "user": req.target, "src_ip": "85.x.x.x", "status": "success"},
            {"ts": _ts(1, 9, 2, 11),  "event": "VPN connect",    "user": req.target, "src_ip": "91.x.x.x", "status": "success"},
        ],
        "dns": [
            {"ts": _ts(0, 10, 0, 1),  "event": "DNS query", "host": req.target, "query": "api.internal.corp", "response": "10.0.5.22"},
            {"ts": _ts(0, 10, 0, 5),  "event": "DNS query", "host": req.target, "query": "db.internal.corp",  "response": "10.0.6.10"},
        ],
        "auth": [
            {"ts": _ts(0, 8, 11, 58), "event": "AD auth success", "user": req.target, "host": "ws-014.corp", "status": "success"},
            {"ts": _ts(1, 7, 55, 12), "event": "AD auth fail",    "user": req.target, "host": "ws-014.corp", "status": "failed"},
        ],
    }
    entries = templates.get(req.type, [])
    return {
        "type": req.type, "target": req.target, "days": req.days,
        "count": len(entries), "entries": entries, "query_logged": True,
    }
