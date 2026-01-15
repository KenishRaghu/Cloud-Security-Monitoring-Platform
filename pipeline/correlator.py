import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

IN_FILE = Path(__file__).parent / "data" / "normalized" / "normalized_logs.json"
OUT_FILE = Path(__file__).parent / "data" / "normalized" / "correlated_alerts.json"


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def rule_suspicious_ip_cross_cloud(events: list[dict], window_minutes: int = 10) -> list[dict]:
    alerts = []
    by_ip = defaultdict(list)

    for e in events:
        by_ip[e["source_ip"]].append(e)

    for ip, ip_events in by_ip.items():
        providers = {e["provider"] for e in ip_events}
        if len(providers) < 2:
            continue
        ip_events.sort(key=lambda x: x["timestamp"])
        if parse_ts(ip_events[-1]["timestamp"]) - parse_ts(ip_events[0]["timestamp"]) <= timedelta(minutes=window_minutes):
            alerts.append(
                {
                    "rule_id": "R1",
                    "title": "Suspicious IP across multiple clouds",
                    "severity": "High",
                    "description": f"IP {ip} appears across {', '.join(sorted(providers))} within {window_minutes} minutes",
                    "matched_events": ip_events,
                }
            )

    return alerts


def rule_bruteforce(events: list[dict], min_failed_attempts: int = 2) -> list[dict]:
    alerts = []
    failed_by_identity = defaultdict(list)

    for e in events:
        if "login" in e["event_type"].lower() and e["status"] in {"failed", "failure"}:
            failed_by_identity[e["identity"]].append(e)

    for identity, fails in failed_by_identity.items():
        if len(fails) >= min_failed_attempts:
            alerts.append(
                {
                    "rule_id": "R2",
                    "title": "Possible brute-force login",
                    "severity": "Medium",
                    "description": f"{identity} has {len(fails)} failed login attempts",
                    "matched_events": fails,
                }
            )

    return alerts


def rule_priv_esc_sequence(events: list[dict], window_minutes: int = 15) -> list[dict]:
    alerts = []
    privileged_keywords = ["policy", "roleassignments/write", "setiampolicy", "administrator"]

    by_identity = defaultdict(list)
    for e in events:
        by_identity[e["identity"]].append(e)

    for identity, identity_events in by_identity.items():
        identity_events.sort(key=lambda x: x["timestamp"])
        suspicious = [
            e
            for e in identity_events
            if any(k in e["event_type"].lower() for k in privileged_keywords)
            or e["severity"].lower() in {"high", "critical"}
        ]
        if len(suspicious) >= 2:
            if parse_ts(suspicious[-1]["timestamp"]) - parse_ts(suspicious[0]["timestamp"]) <= timedelta(minutes=window_minutes):
                alerts.append(
                    {
                        "rule_id": "R3",
                        "title": "Potential privilege escalation sequence",
                        "severity": "Critical",
                        "description": f"{identity} executed multiple high-risk IAM actions in {window_minutes} minutes",
                        "matched_events": suspicious,
                    }
                )

    return alerts


def main() -> None:
    events = json.loads(IN_FILE.read_text())
    alerts = []
    alerts.extend(rule_suspicious_ip_cross_cloud(events))
    alerts.extend(rule_bruteforce(events))
    alerts.extend(rule_priv_esc_sequence(events))

    OUT_FILE.write_text(json.dumps(alerts, indent=2))
    print(f"wrote {len(alerts)} correlation alerts -> {OUT_FILE}")


if __name__ == "__main__":
    main()
