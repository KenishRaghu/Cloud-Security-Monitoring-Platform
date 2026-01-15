def scan_azure(config: dict) -> list[dict]:
    findings = []

    for sa in config.get("storage_accounts", []):
        if not sa.get("https_traffic_only", True):
            findings.append(
                {
                    "cloud": "azure",
                    "resource_id": sa.get("name"),
                    "check": "Storage HTTPS enforcement",
                    "severity": "Medium",
                    "description": "HTTPS-only traffic is disabled for storage account.",
                    "risk": "Data in transit can be intercepted or downgraded.",
                }
            )

    return findings
