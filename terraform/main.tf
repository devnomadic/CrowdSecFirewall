locals {
  worker_source   = "${path.module}/../src/worker.js"
  reporter_source = "${path.module}/../src/reporter.js"
}

resource "cloudflare_workers_kv_namespace" "blocklist" {
  account_id = var.account_id
  title      = var.name
}

# Addresses reported in the last day, and the CrowdSec login.
resource "cloudflare_workers_kv_namespace" "reported" {
  account_id = var.account_id
  title      = "${var.name}-reporter"
}

# No route: only the firewall can reach it, through its service binding.
resource "cloudflare_workers_script" "reporter" {
  account_id         = var.account_id
  script_name        = "${var.name}-reporter"
  content_file       = local.reporter_source
  content_sha256     = filesha256(local.reporter_source)
  main_module        = "reporter.js"
  compatibility_date = "2026-12-01"

  bindings = concat(
    [
      {
        type         = "kv_namespace"
        name         = "REPORTED"
        namespace_id = cloudflare_workers_kv_namespace.reported.id
      },
      {
        type = "plain_text"
        name = "REPORT_ENABLED"
        text = tostring(var.report_enabled)
      },
      {
        type = "plain_text"
        name = "CROWDSEC_ENABLED"
        text = tostring(var.crowdsec_report_enabled)
      },
    ],
    [
      for key in [var.abuseipdb_api_key] : {
        type = "secret_text"
        name = "ABUSEIPDB_API_KEY"
        text = key
      } if nonsensitive(key != "")
    ],
  )

  observability = {
    enabled = true
  }
}

# The reporter trusts its caller, so it must have no public workers.dev or preview address.
resource "cloudflare_workers_script_subdomain" "reporter" {
  account_id       = var.account_id
  script_name      = cloudflare_workers_script.reporter.script_name
  enabled          = false
  previews_enabled = false
}

resource "cloudflare_workers_script" "firewall" {
  account_id         = var.account_id
  script_name        = var.name
  content_file       = local.worker_source
  content_sha256     = filesha256(local.worker_source)
  main_module        = "worker.js"
  compatibility_date = "2026-12-01"

  bindings = [
    {
      type    = "service"
      name    = "REPORTER"
      service = cloudflare_workers_script.reporter.script_name
    },
    {
      type         = "kv_namespace"
      name         = "BLOCKLIST"
      namespace_id = cloudflare_workers_kv_namespace.blocklist.id
    },
    {
      type = "plain_text"
      name = "BLOCKLIST_URL"
      text = var.blocklist_url
    },
    {
      type = "plain_text"
      name = "ALLOWLIST"
      text = join(",", var.allowlist)
    },
    {
      type = "secret_text"
      name = "BLOCKLIST_USERNAME"
      text = var.blocklist_username
    },
    {
      type = "secret_text"
      name = "BLOCKLIST_PASSWORD"
      text = var.blocklist_password
    },
  ]

  observability = {
    enabled = true
  }
}

# Runs hourly so a failed pull is retried; the Worker itself only pulls every 24 h.
resource "cloudflare_workers_cron_trigger" "sync" {
  account_id  = var.account_id
  script_name = cloudflare_workers_script.firewall.script_name
  schedules   = [{ cron = "17 * * * *" }]
}

resource "cloudflare_workers_route" "firewall" {
  for_each = var.route_patterns

  zone_id = var.zone_id
  pattern = each.value
  script  = cloudflare_workers_script.firewall.script_name
}
