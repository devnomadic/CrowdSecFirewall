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

variable "forward_enabled" {
  description = "Send requests to the honeypot's engine. When false, the reporting Worker only logs them."
  type        = bool
  default     = false
}

variable "honeypot_url" {
  description = "Address of the honeypot, e.g. https://name-abc123.azurewebsites.net."
  type        = string
  default     = ""

  validation {
    condition     = var.honeypot_url == "" || startswith(var.honeypot_url, "https://")
    error_message = "honeypot_url must use https."
  }
}

variable "honeypot_ingest_key" {
  description = "Secret shared with the honeypot, at least 32 letters, digits, - or _."
  type        = string
  sensitive   = true
  default     = ""
}
