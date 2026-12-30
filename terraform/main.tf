locals {
  worker_source = "${path.module}/../src/worker.js"
}

resource "cloudflare_workers_kv_namespace" "blocklist" {
  account_id = var.account_id
  title      = var.name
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
