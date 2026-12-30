output "worker_name" {
  value = cloudflare_workers_script.firewall.script_name
}

output "kv_namespace_id" {
  value = cloudflare_workers_kv_namespace.blocklist.id
}
