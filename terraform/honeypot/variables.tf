variable "resource_group_name" {
  description = "Existing resource group used only by the honeypot."
  type        = string
  default     = "crowdsec-honeypot"
}

variable "app_name" {
  description = "Start of the App Service name; a random ending is added. Do not say honeypot."
  type        = string
}

variable "generation" {
  description = "Change this to replace the app with one at a new random address."
  type        = string
  default     = "1"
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
