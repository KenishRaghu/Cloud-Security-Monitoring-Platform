import json
from pathlib import Path

from aws_scanner import scan_aws
from azure_scanner import scan_azure
from gcp_scanner import scan_gcp

BASE = Path(__file__).parent
SAMPLE_DIR = BASE / "sample_configs"
OUT_FILE = BASE / "findings.json"


def main() -> None:
    aws_config = json.loads((SAMPLE_DIR / "aws_resources.json").read_text())
    azure_config = json.loads((SAMPLE_DIR / "azure_resources.json").read_text())
    gcp_config = json.loads((SAMPLE_DIR / "gcp_resources.json").read_text())

    findings = []
    findings.extend(scan_aws(aws_config))
    findings.extend(scan_azure(azure_config))
    findings.extend(scan_gcp(gcp_config))

    OUT_FILE.write_text(json.dumps(findings, indent=2))
    print(f"wrote {len(findings)} vulnerability findings -> {OUT_FILE}")


if __name__ == "__main__":
    main()
