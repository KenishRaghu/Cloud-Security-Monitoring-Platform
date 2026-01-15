variable "enable_simulation" {
  description = "Use simulated data sources instead of live cloud accounts"
  type        = bool
  default     = true
}

variable "central_log_destination" {
  description = "Where collectors send normalized logs"
  type        = string
  default     = "local://pipeline/data/sample_raw"
}

variable "polling_seconds" {
  description = "Polling interval for simulated collectors"
  type        = number
  default     = 30
}
