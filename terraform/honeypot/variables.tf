variable "resource_group_name" {
  description = "Existing resource group used only by the honeypot."
  type        = string
  default     = "crowdsec-honeypot"
}

variable "app_name" {
  description = "App Service name, which is also its address. Must be unique across Azure. Do not say honeypot."
  type        = string
}

variable "container_image" {
  description = "Image on ghcr.io as owner/name:tag. It must be public."
  type        = string
}

variable "abuseipdb_api_key" {
  description = "AbuseIPDB API key for reporting banned IPs. Empty to not report."
  type        = string
  sensitive   = true
  default     = ""
}

variable "ingest_key" {
  description = "Secret the firewall sends with forwarded requests. Empty to accept none."
  type        = string
  sensitive   = true
  default     = ""
}

variable "allowlist" {
  description = "IPs or CIDRs the honeypot never treats as attackers."
  type        = list(string)
  default     = []
}

variable "enroll_key" {
  description = "CrowdSec Console enrollment key. Empty to skip enrollment."
  type        = string
  sensitive   = true
  default     = ""
}
