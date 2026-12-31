# Created outside Terraform so the deploy identity needs no subscription-wide rights.
data "azurerm_resource_group" "honeypot" {
  name = var.resource_group_name
}

data "azurerm_client_config" "current" {}

# Part of the app's address. It only changes when var.generation does.
resource "random_string" "app" {
  length  = 6
  upper   = false
  special = false

  keepers = {
    generation = var.generation
  }
}

resource "random_string" "vault" {
  length  = 12
  upper   = false
  special = false
}

# Holds only the engine's CrowdSec credentials, because the honeypot can read and write it.
# It outlives the app, so a new address is still the same engine.
resource "azurerm_key_vault" "honeypot" {
  name                       = "kv-${random_string.vault.result}"
  resource_group_name        = data.azurerm_resource_group.honeypot.name
  location                   = data.azurerm_resource_group.honeypot.location
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  soft_delete_retention_days = 7
  purge_protection_enabled   = true

  # Access policies, so the deploy identity needs no right to assign roles.
  rbac_authorization_enabled = false
}

resource "azurerm_key_vault_access_policy" "honeypot" {
  key_vault_id       = azurerm_key_vault.honeypot.id
  tenant_id          = data.azurerm_client_config.current.tenant_id
  object_id          = azurerm_linux_web_app.honeypot.identity[0].principal_id
  secret_permissions = ["Get", "Set"]
}

resource "azurerm_service_plan" "honeypot" {
  name                = "${var.app_name}-plan"
  resource_group_name = data.azurerm_resource_group.honeypot.name
  location            = data.azurerm_resource_group.honeypot.location
  os_type             = "Linux"
  sku_name            = "B1"
}

# This app is meant to be attacked. Its identity can only get and set secrets in the vault above.
resource "azurerm_linux_web_app" "honeypot" {
  name                = "${var.app_name}-${random_string.app.result}"
  resource_group_name = data.azurerm_resource_group.honeypot.name
  location            = data.azurerm_resource_group.honeypot.location
  service_plan_id     = azurerm_service_plan.honeypot.id

  https_only                                     = false
  ftp_publish_basic_authentication_enabled       = false
  webdeploy_publish_basic_authentication_enabled = false

  identity {
    type = "SystemAssigned"
  }

  site_config {
    always_on  = true
    ftps_state = "Disabled"

    application_stack {
      docker_registry_url = "https://ghcr.io"
      docker_image_name   = var.container_image
    }
  }

  app_settings = merge(
    {
      WEBSITES_PORT                       = "80"
      WEBSITES_ENABLE_APP_SERVICE_STORAGE = "false"
      KEY_VAULT_URL                       = azurerm_key_vault.honeypot.vault_uri
      WEBSITES_CONTAINER_START_TIME_LIMIT = "600"
    },
    var.abuseipdb_api_key == "" ? {} : { ABUSEIPDB_API_KEY = var.abuseipdb_api_key },
    length(var.allowlist) == 0 ? {} : { ALLOWLIST = join(",", var.allowlist) },
    var.enroll_key == "" ? {} : {
      ENROLL_KEY           = var.enroll_key
      ENROLL_INSTANCE_NAME = var.app_name
    },
  )
}
