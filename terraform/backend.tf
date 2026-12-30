# State lives in a Cloudflare R2 bucket through the S3-compatible API.
# Bucket and endpoint are passed to `terraform init` with -backend-config.
terraform {
  backend "s3" {
    key          = "crowdsec-firewall/terraform.tfstate"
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
