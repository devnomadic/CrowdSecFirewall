variable "resource_group_name" {
  description = "Existing resource group used only by the honeypot."
  type        = string
  default     = "crowdsec-honeypot"
}

variable "app_name" {
  description = "Globally unique App Service name. Pick something that does not say honeypot."
  type        = string
}

variable "container_image" {
  description = "Image on ghcr.io as owner/name:tag. It must be public."
  type        = string
}

variable "enroll_key" {
  description = "CrowdSec Console enrollment key. Empty to skip enrollment."
  type        = string
  sensitive   = true
  default     = ""
}
