# Created outside Terraform so the deploy identity needs no subscription-wide rights.
data "azurerm_resource_group" "honeypot" {
  name = var.resource_group_name
}

resource "azurerm_service_plan" "honeypot" {
  name                = "${var.app_name}-plan"
  resource_group_name = data.azurerm_resource_group.honeypot.name
  location            = data.azurerm_resource_group.honeypot.location
  os_type             = "Linux"
  sku_name            = "B1"
}

# No managed identity and no links to other resources: this app is meant to be attacked.
resource "azurerm_linux_web_app" "honeypot" {
  name                = var.app_name
  resource_group_name = data.azurerm_resource_group.honeypot.name
  location            = data.azurerm_resource_group.honeypot.location
  service_plan_id     = azurerm_service_plan.honeypot.id

  https_only                                     = false
  ftp_publish_basic_authentication_enabled       = false
  webdeploy_publish_basic_authentication_enabled = false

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
      WEBSITES_ENABLE_APP_SERVICE_STORAGE = "true" # keeps /home across restarts
      WEBSITES_CONTAINER_START_TIME_LIMIT = "600"
    },
    var.enroll_key == "" ? {} : {
      ENROLL_KEY           = var.enroll_key
      ENROLL_INSTANCE_NAME = var.app_name
    },
  )
}
