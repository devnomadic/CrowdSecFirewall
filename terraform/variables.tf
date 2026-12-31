variable "account_id" {
  description = "Cloudflare account ID."
  type        = string
}

variable "zone_id" {
  description = "ID of the zone to protect."
  type        = string
}

variable "route_patterns" {
  description = "Routes the firewall runs on, e.g. [\"example.com/*\"]. The DNS records must be proxied."
  type        = set(string)
}

variable "name" {
  description = "Name for the Worker and its KV namespace."
  type        = string
  default     = "crowdsec-firewall"
}

variable "blocklist_url" {
  description = "Content URL of the CrowdSec Raw IP List integration."
  type        = string

  validation {
    condition     = startswith(var.blocklist_url, "https://")
    error_message = "blocklist_url must use https."
  }
}

variable "blocklist_username" {
  description = "Basic Auth username of the integration."
  type        = string
  sensitive   = true
}

variable "blocklist_password" {
  description = "Basic Auth password of the integration."
  type        = string
  sensitive   = true
}

variable "allowlist" {
  description = "IPs or CIDRs that are never blocked."
  type        = list(string)
  default     = []
}

variable "abuseipdb_api_key" {
  description = "AbuseIPDB API key for the reporting Worker. Empty to only log."
  type        = string
  sensitive   = true
  default     = ""
}

variable "report_enabled" {
  description = "Send reports to AbuseIPDB. When false, the reporting Worker only logs what it would report."
  type        = bool
  default     = false
}

variable "crowdsec_report_enabled" {
  description = "Send signals to CrowdSec. When false, the reporting Worker only logs what it would send."
  type        = bool
  default     = false
}
