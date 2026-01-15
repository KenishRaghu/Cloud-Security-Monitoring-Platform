import json
from pathlib import Path

RAW_DIR = Path(__file__).parent / "data" / "sample_raw"
OUT_DIR = Path(__file__).parent / "data" / "normalized"
OUT_DIR.mkdir(parents=True, exist_ok=True)


SEVERITY_MAP = {
    "NOTICE": "Low",
    "WARNING": "Medium",
    "ERROR": "High",
    "CRITICAL": "Critical",
}


def normalize_aws(event: dict) -> dict:
    return {
        "provider": "aws",
        "timestamp": event.get("eventTime"),
        "severity": event.get("severity", "Medium"),
        "event_type": event.get("eventName", "Unknown"),
        "source_ip": event.get("sourceIPAddress", "unknown"),
        "identity": event.get("userIdentity", {}).get("userName", "unknown"),
        "status": "failed" if event.get("errorCode") else "success",
        "raw": event,
    }


def normalize_azure(event: dict) -> dict:
    level = event.get("level", "Informational")
    severity = event.get("severity") or ("High" if level == "Error" else "Medium")
    return {
        "provider": "azure",
        "timestamp": event.get("time"),
        "severity": severity,
        "event_type": event.get("operationName", {}).get("value", "Unknown"),
        "source_ip": event.get("callerIpAddress", "unknown"),
        "identity": event.get("caller", "unknown"),
        "status": (event.get("resultType") or "Unknown").lower(),
        "raw": event,
    }


def normalize_gcp(event: dict) -> dict:
    payload = event.get("protoPayload", {})
    return {
        "provider": "gcp",
        "timestamp": event.get("timestamp"),
        "severity": SEVERITY_MAP.get(event.get("severity", "NOTICE"), "Medium"),
        "event_type": payload.get("methodName", "Unknown"),
        "source_ip": payload.get("requestMetadata", {}).get("callerIp", "unknown"),
        "identity": payload.get("authenticationInfo", {}).get("principalEmail", "unknown"),
        "status": "success",
        "raw": event,
    }


def main() -> None:
    normalized = []
    for provider in ["aws", "azure", "gcp"]:
        file_path = RAW_DIR / f"{provider}_logs.json"
        events = json.loads(file_path.read_text())
        for event in events:
            if provider == "aws":
                normalized.append(normalize_aws(event))
            elif provider == "azure":
                normalized.append(normalize_azure(event))
            else:
                normalized.append(normalize_gcp(event))

    normalized.sort(key=lambda e: e["timestamp"])
    out_file = OUT_DIR / "normalized_logs.json"
    out_file.write_text(json.dumps(normalized, indent=2))
    print(f"wrote {len(normalized)} normalized events -> {out_file}")


if __name__ == "__main__":
    main()
