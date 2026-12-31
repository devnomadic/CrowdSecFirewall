terraform {
  required_version = ">= 1.11"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }

  # Same R2 bucket as the firewall, separate state.
  backend "s3" {
    key          = "crowdsec-firewall/honeypot.tfstate"
    region       = "auto"
    use_lockfile = true

    use_path_style              = true
    skip_credentials_validation = true
    skip_metadata_api_check     = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_s3_checksum            = true
  }
}

provider "azurerm" {
  features {
    key_vault {
      # Purge protection blocks purging, so a destroyed vault is left to expire.
      purge_soft_delete_on_destroy = false
    }
  }

  # The deploy identity only has rights on the honeypot resource group.
  resource_provider_registrations = "none"
}
