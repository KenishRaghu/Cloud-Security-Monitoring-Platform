def scan_aws(config: dict) -> list[dict]:
    findings = []

    for bucket in config.get("s3_buckets", []):
        if bucket.get("public_read") or bucket.get("public_write"):
            findings.append(
                {
                    "cloud": "aws",
                    "resource_id": bucket.get("name"),
                    "check": "S3 public access",
                    "severity": "High",
                    "description": "S3 bucket allows public access.",
                    "risk": "Public data exposure or unauthorized modification.",
                }
            )

    return findings
