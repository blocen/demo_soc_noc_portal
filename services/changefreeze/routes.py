from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Body

from .models import ChangeFreezeRequest, ChangeFreezeResponse

router = APIRouter(prefix="/api/changefreeze", tags=["changefreeze"])


def _window(
    id: str,
    name: str,
    start_delta_days: float,
    end_delta_days: float,
    start_hour: int,
    end_hour: int,
    reason: str,
    affected_systems: list[str],
    type: str,
) -> dict:
    """Build a freeze window with start/end times relative to now."""
    now = datetime.now()
    start = (now + timedelta(days=start_delta_days)).replace(
        hour=start_hour, minute=0, second=0, microsecond=0
    )
    end = (now + timedelta(days=end_delta_days)).replace(
        hour=end_hour, minute=0, second=0, microsecond=0
    )
    return {
        "id": id,
        "name": name,
        "start": start.strftime("%Y-%m-%dT%H:%M:%S"),
        "end": end.strftime("%Y-%m-%dT%H:%M:%S"),
        "reason": reason,
        "affected_systems": affected_systems,
        "type": type,
    }


@router.post("/list", response_model=ChangeFreezeResponse)
async def list_change_freezes(
    req: Annotated[
        ChangeFreezeRequest,
        Body(
            openapi_examples={
                "upcoming": {"summary": "Upcoming freezes only", "value": {"show_past": False}},
                "all":      {"summary": "Include past freezes",  "value": {"show_past": True}},
            }
        ),
    ],
):
    """
    TODO: Replace mock with real change management data.
    Example for ServiceNow:
        import pysnow
        sn = pysnow.Client(instance=SN_INSTANCE, user=SN_USER, password=SN_PASS)
        table = sn.resource(api_path='/table/change_request')
        result = table.get(query={'type': 'freeze', 'active': True})
    Example for Jira Service Management:
        jira.search_issues('project=CHG AND issuetype="Change Freeze" AND status!=Done')
    """
    # All dates are relative to now — the demo never goes stale
    all_windows = [
        _window(
            id="CF-UPC-001", name="Upcoming Release Freeze",
            start_delta_days=1, end_delta_days=4, start_hour=18, end_hour=6,
            reason="Quarterly release deployment — all non-emergency changes suspended.",
            affected_systems=["ERP", "API Gateway", "Auth Service"],
            type="release",
        ),
        _window(
            id="CF-UPC-002", name="Bank Holiday Freeze",
            start_delta_days=4, end_delta_days=7, start_hour=0, end_hour=8,
            reason="Reduced on-call staffing over public holiday weekend.",
            affected_systems=["All production systems"],
            type="holiday",
        ),
        _window(
            id="CF-UPC-003", name="Core Network Maintenance",
            start_delta_days=49, end_delta_days=50, start_hour=22, end_hour=4,
            reason="Scheduled core switch firmware upgrade — network impact expected.",
            affected_systems=["Network Core", "Datacenter Interconnect", "VPN"],
            type="maintenance",
        ),
        # Past windows — only shown when show_past=True
        _window(
            id="CF-PST-001", name="Previous Release Freeze",
            start_delta_days=-48, end_delta_days=-44, start_hour=18, end_hour=6,
            reason="Quarterly release cycle — changes suspended.",
            affected_systems=["ERP", "API Gateway", "Auth Service"],
            type="release",
        ),
        _window(
            id="CF-PST-002", name="Year-End Freeze",
            start_delta_days=-128, end_delta_days=-112, start_hour=0, end_hour=8,
            reason="Year-end trading period — zero-change window.",
            affected_systems=["All production systems"],
            type="holiday",
        ),
    ]

    now_str = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    windows = all_windows if req.show_past else [w for w in all_windows if w["end"] >= now_str]
    active = [w for w in all_windows if w["start"] <= now_str <= w["end"]]

    return {
        "windows": windows,
        "count": len(windows),
        "active_now": len(active) > 0,
        "active_window": active[0]["name"] if active else None,
    }
