output "collector_configs" {
  description = "Generated collector definitions for each cloud"
  value = {
    for k, v in local_file.collector_config :
    k => v.filename
  }
}

output "simulation_mode" {
  value = var.enable_simulation
}
