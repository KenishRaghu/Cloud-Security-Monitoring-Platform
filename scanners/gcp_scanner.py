def scan_gcp(config: dict) -> list[dict]:
    findings = []

    for fw in config.get("firewall_rules", []):
        cidrs = fw.get("source_ranges", [])
        open_world = "0.0.0.0/0" in cidrs
        risky_ports = any(port in fw.get("ports", []) for port in ["22", "3389"])

        if open_world and risky_ports:
            findings.append(
                {
                    "cloud": "gcp",
                    "resource_id": fw.get("name"),
                    "check": "Overly permissive firewall rule",
                    "severity": "Critical",
                    "description": "Firewall exposes admin ports (22/3389) to the public internet.",
                    "risk": "High likelihood of brute-force attacks and remote compromise.",
                }
            )

    return findings
