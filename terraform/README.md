# Terraform log collection bootstrap

This Terraform layer provisions **log collector definitions** for:
- AWS CloudTrail
- Azure Activity Log
- GCP Cloud Audit Logs

In portfolio/demo mode (`enable_simulation=true`), it generates JSON collector artifacts under `terraform/generated/` that the Python pipeline uses.

## Commands

```bash
cd terraform
terraform init
terraform apply -auto-approve
```

## Notes

- This project is intentionally simulation-first so it runs without cloud accounts.
- To adapt for real accounts, replace `local_file` resources with provider-native sink/subscription resources and keep the same downstream pipeline interface.
