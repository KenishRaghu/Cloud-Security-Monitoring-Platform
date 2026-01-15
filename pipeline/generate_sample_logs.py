import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT_DIR = Path(__file__).parent / "data" / "sample_raw"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def build_logs() -> dict:
    base = datetime.now(tz=timezone.utc) - timedelta(minutes=20)
    suspicious_ip = "185.199.110.153"

    aws = [
        {
            "eventVersion": "1.08",
            "userIdentity": {"type": "IAMUser", "userName": "alice-admin"},
            "eventTime": iso(base + timedelta(minutes=1)),
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "awsRegion": "us-east-1",
            "sourceIPAddress": suspicious_ip,
            "userAgent": "Mozilla/5.0",
            "errorCode": "FailedAuthentication",
            "severity": "High",
        },
        {
            "eventVersion": "1.08",
            "userIdentity": {"type": "IAMUser", "userName": "alice-admin"},
            "eventTime": iso(base + timedelta(minutes=3)),
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachUserPolicy",
            "awsRegion": "us-east-1",
            "sourceIPAddress": suspicious_ip,
            "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
            "severity": "Critical",
        },
        {
            "eventVersion": "1.08",
            "userIdentity": {"type": "AssumedRole", "userName": "security-automation"},
            "eventTime": iso(base + timedelta(minutes=7)),
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutBucketPolicy",
            "awsRegion": "us-west-2",
            "sourceIPAddress": "34.201.22.1",
            "severity": "Medium",
        },
    ]

    azure = [
        {
            "time": iso(base + timedelta(minutes=2)),
            "resourceId": "/subscriptions/demo/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1",
            "operationName": {"value": "Microsoft.Compute/virtualMachines/write"},
            "category": {"value": "Administrative"},
            "resultType": "Failure",
            "callerIpAddress": suspicious_ip,
            "caller": "alice@corp.example",
            "level": "Error",
            "severity": "High",
        },
        {
            "time": iso(base + timedelta(minutes=4)),
            "resourceId": "/subscriptions/demo/resourceGroups/rg1/providers/Microsoft.Authorization/roleAssignments",
            "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
            "category": {"value": "Administrative"},
            "resultType": "Success",
            "callerIpAddress": suspicious_ip,
            "caller": "alice@corp.example",
            "level": "Informational",
            "severity": "Critical",
        },
        {
            "time": iso(base + timedelta(minutes=12)),
            "resourceId": "/subscriptions/demo/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1",
            "operationName": {"value": "Microsoft.Network/networkSecurityGroups/write"},
            "category": {"value": "Security"},
            "resultType": "Success",
            "callerIpAddress": "52.165.88.10",
            "caller": "ops@corp.example",
            "level": "Warning",
            "severity": "Medium",
        },
    ]

    gcp = [
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "methodName": "google.iam.admin.v1.SetIamPolicy",
                "serviceName": "cloudresourcemanager.googleapis.com",
                "authenticationInfo": {"principalEmail": "alice@corp.example"},
                "requestMetadata": {"callerIp": "203.0.113.77"},
            },
            "severity": "NOTICE",
            "timestamp": iso(base + timedelta(minutes=5)),
            "resource": {"type": "project", "labels": {"project_id": "demo-sec"}},
        },
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "methodName": "google.cloud.compute.v1.Firewalls.Insert",
                "serviceName": "compute.googleapis.com",
                "authenticationInfo": {"principalEmail": "svc-ci@demo.iam.gserviceaccount.com"},
                "requestMetadata": {"callerIp": "34.68.200.44"},
            },
            "severity": "WARNING",
            "timestamp": iso(base + timedelta(minutes=8)),
            "resource": {"type": "gce_firewall_rule", "labels": {"project_id": "demo-sec"}},
        },
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "methodName": "google.cloud.compute.v1.Instances.SetMetadata",
                "serviceName": "compute.googleapis.com",
                "authenticationInfo": {"principalEmail": "alice@corp.example"},
                "requestMetadata": {"callerIp": suspicious_ip},
            },
            "severity": "ERROR",
            "timestamp": iso(base + timedelta(minutes=6)),
            "resource": {"type": "gce_instance", "labels": {"project_id": "demo-sec"}},
        },
    ]

    return {"aws": aws, "azure": azure, "gcp": gcp}


def main() -> None:
    logs = build_logs()
    for provider, events in logs.items():
        out_file = OUT_DIR / f"{provider}_logs.json"
        out_file.write_text(json.dumps(events, indent=2))
        print(f"wrote {len(events)} {provider} events -> {out_file}")


if __name__ == "__main__":
    main()
