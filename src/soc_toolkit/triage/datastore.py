"""Read-only access to telemetry for the triage agent.

``JsonDatastore`` serves the synthetic scenario in ``samples/``. It mirrors the shape
of the Sentinel tables the queries would hit (SigninLogs, OfficeActivity, EmailEvents,
UrlClickEvents, DeviceProcessEvents), so a Sentinel-backed implementation only has to
provide the same methods with KQL behind them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Protocol


class Datastore(Protocol):
    def incident(self, incident_id: str) -> dict | None: ...
    def signins(self, user: str | None, ip: str | None, result_type: str | None,
                since: str | None, until: str | None) -> list[dict]: ...
    def mailbox_activity(self, user: str, since: str | None, until: str | None) -> list[dict]: ...
    def email_events(self, user: str | None, sender_domain: str | None,
                     since: str | None, until: str | None) -> list[dict]: ...
    def url_clicks(self, user: str) -> list[dict]: ...
    def device_events(self, device: str, since: str | None, until: str | None) -> list[dict]: ...
    def user_profile(self, user: str) -> dict | None: ...


def _in_window(event: dict, since: str | None, until: str | None) -> bool:
    # Timestamps are ISO-8601 UTC strings ("2026-12-10T08:21:40Z"), so they sort as text
    time = event.get("TimeGenerated", "")
    return (since is None or time >= since) and (until is None or time <= until)


def _same(a: str | None, b: str | None) -> bool:
    return (a or "").lower() == (b or "").lower()


class JsonDatastore:
    def __init__(self, samples_dir: str | Path) -> None:
        root = Path(samples_dir)
        self._incidents_dir = root / "incidents"
        telemetry = root / "telemetry"
        self._signins = self._load(telemetry / "signin_logs.json")
        self._office = self._load(telemetry / "office_activity.json")
        self._emails = self._load(telemetry / "email_events.json")
        self._clicks = self._load(telemetry / "url_clicks.json")
        self._processes = self._load(telemetry / "device_process_events.json")
        self._users = {k.lower(): v for k, v in self._load(telemetry / "users.json").items()}

    @staticmethod
    def _load(path: Path) -> Any:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)

    def incident(self, incident_id: str) -> dict | None:
        path = self._incidents_dir / f"{incident_id}.json"
        if path.resolve().parent != self._incidents_dir.resolve() or not path.exists():
            return None
        return self._load(path)

    def signins(self, user=None, ip=None, result_type=None, since=None, until=None) -> list[dict]:
        return [
            e for e in self._signins
            if (user is None or _same(e["UserPrincipalName"], user))
            and (ip is None or e["IPAddress"] == ip)
            and (result_type is None or e["ResultType"] == result_type)
            and _in_window(e, since, until)
        ]

    def mailbox_activity(self, user, since=None, until=None) -> list[dict]:
        return [e for e in self._office if _same(e["UserId"], user) and _in_window(e, since, until)]

    def email_events(self, user=None, sender_domain=None, since=None, until=None) -> list[dict]:
        def matches(e: dict) -> bool:
            if user and not (_same(e["RecipientEmailAddress"], user) or _same(e["SenderFromAddress"], user)):
                return False
            sender_host = e["SenderFromAddress"].rsplit("@", 1)[-1]
            return (sender_domain is None or _same(sender_host, sender_domain)) and _in_window(e, since, until)

        return [e for e in self._emails if matches(e)]

    def url_clicks(self, user) -> list[dict]:
        return [e for e in self._clicks if _same(e["AccountUpn"], user)]

    def device_events(self, device, since=None, until=None) -> list[dict]:
        return [e for e in self._processes if _same(e["DeviceName"], device) and _in_window(e, since, until)]

    def user_profile(self, user) -> dict | None:
        profile = self._users.get(user.lower())
        return {"userPrincipalName": user.lower(), **profile} if profile else None
