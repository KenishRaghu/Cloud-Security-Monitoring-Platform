terraform {
  required_version = ">= 1.5.0"

  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

locals {
  providers = ["aws", "azure", "gcp"]
}

resource "random_id" "collector" {
  for_each    = toset(local.providers)
  byte_length = 4
}

# Demo/portfolio mode: generate collector definitions that represent
# CloudTrail, Azure Activity Log, and GCP Audit Log subscriptions.
resource "local_file" "collector_config" {
  for_each = toset(local.providers)

  filename = "${path.module}/generated/${each.key}_collector.json"
  content = jsonencode({
    provider        = each.key
    collector_id    = random_id.collector[each.key].hex
    mode            = var.enable_simulation ? "simulated" : "real"
    destination     = var.central_log_destination
    polling_seconds = var.polling_seconds
    enabled         = true
    schema          = each.key == "aws" ? "CloudTrail" : each.key == "azure" ? "ActivityLog" : "AuditLog"
  })
}
