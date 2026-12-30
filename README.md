# CrowdSec firewall on Cloudflare Workers

Blocks requests from IPs on a CrowdSec Console blocklist with a `403`. Terraform manages all
Cloudflare resources. Designed for the Workers Free plan.

- `src/worker.js`: checks each request, and syncs the list on a cron trigger
- `terraform/`: KV namespace, Worker, cron trigger, routes
- [honeypot/](honeypot/README.md): optional decoy site on Azure that reports attackers to CrowdSec

## Infrastructure

```mermaid
flowchart LR
    visitor([Visitor])
    origin[(Origin server)]
    crowdsec["CrowdSec Console<br/>Raw IP List integration"]
    tf["Terraform<br/>GitHub Actions"]
    state[("R2 bucket<br/>Terraform state")]

    subgraph cf["Cloudflare"]
        route["Workers routes<br/>(proxied zone)"]
        cron["Cron trigger<br/>hourly at :17"]
        worker["Worker<br/>crowdsec-firewall"]
        kv[("Workers KV<br/>list, meta")]
    end

    visitor -->|HTTPS request| route
    route --> worker
    worker -->|IP listed: 403| visitor
    worker -->|otherwise: forward| origin

    cron -->|starts sync| worker
    worker -->|"pull list, at most once per 24 h<br/>(HTTPS, Basic Auth)"| crowdsec
    worker <-->|read and write list| kv

    tf -.->|creates and configures| cf
    tf -.->|reads and writes state| state
```

Solid lines are runtime traffic; dotted lines are deployment. Responses from the origin return
to the visitor through Cloudflare.

## Setup

1. **CrowdSec Console**: create a *Raw IP List* integration and subscribe it to one or more
   blocklists. Save the URL, username and password (shown once).
   - Raise the integration's *pull limit* (default 10,000 IPs) to cover your lists.
   - Leave *IP aggregation* off to keep lookups cheapest.
2. **Cloudflare API token**, with these permissions:
   - Account: *Workers Scripts: Edit*, *Workers KV Storage: Edit*
   - Zone: *Workers Routes: Edit*
3. **State bucket**: create an R2 bucket (for example `crowdsec-firewall-tfstate`) and an R2
   API token with *Object Read & Write* on that bucket. Keep its access key ID and secret.
4. **Deploy** with GitHub Actions (below), or from your machine (needs Terraform 1.11+):

   ```sh
   cd terraform
   cp terraform.tfvars.example terraform.tfvars   # then edit it
   cp backend.hcl.example backend.hcl             # then edit it
   export CLOUDFLARE_API_TOKEN=...
   export AWS_ACCESS_KEY_ID=...                   # R2 access key ID
   export AWS_SECRET_ACCESS_KEY=...               # R2 secret access key
   terraform init -backend-config=backend.hcl
   terraform apply
   ```

5. **Route failure mode**: in the dashboard, set each route's request limit failure mode to
   *Fail open*. The Terraform provider has no setting for it. Without this, visitors can get
   error 1027 once the daily request limit is used up.

The first sync runs at the next :17 past the hour. Until then nothing is blocked.

## Deploy with GitHub Actions

[.github/workflows/deploy.yml](.github/workflows/deploy.yml) runs the tests, then:

- **Pull request to `main`**: `terraform plan` only
- **Push to `main`** or a manual run on `main`: plan, then apply

Under *Settings → Secrets and variables → Actions*, add these at repository level:

| Secret | Value |
| --- | --- |
| `CLOUDFLARE_API_TOKEN` | Token from step 2 |
| `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | R2 token from step 3 |
| `BLOCKLIST_URL`, `BLOCKLIST_USERNAME`, `BLOCKLIST_PASSWORD` | From the CrowdSec integration |

| Variable | Example |
| --- | --- |
| `CLOUDFLARE_ACCOUNT_ID` | `0123abc...` |
| `CLOUDFLARE_ZONE_ID` | `4567def...` |
| `TF_STATE_BUCKET` | `crowdsec-firewall-tfstate` |
| `ROUTE_PATTERNS` | `["example.com/*"]` |
| `ALLOWLIST` (optional) | `["203.0.113.7"]` |

To approve each deploy by hand, add required reviewers to the `production` environment under
*Settings → Environments*. Availability depends on your GitHub plan for private repositories.

## Check it works

- Worker logs in the dashboard show `synced N entries` after the first run.
- To test blocking, pick an address you can send from that is not in `allowlist`, then add it
  to the list in KV (keep the leading and trailing newline). The next sync overwrites it.

## Behaviour and limits

- **Fails open.** If the lookup errors, the request goes to the origin.
- **Daily updates.** The CrowdSec Community tier allows one pull per 24 hours. A failed or
  empty pull keeps the previous list.
- **IP blocks only.** A list has no country or AS decisions and none of your own detections;
  those need a CrowdSec Security Engine (LAPI).
- **Free plan quotas**: 100,000 requests per day across the account, 10 ms CPU per invocation.
  Very large lists may exceed the CPU limit; check the cron logs after the first sync.
- To force a sync, delete the `meta` key from the KV namespace.
- To switch the firewall off, set `route_patterns = []` and apply.

## Secrets

`terraform.tfvars` and the state file contain the blocklist password in plain text.
`terraform.tfvars` is ignored by git. The state is in R2, so limit who can read that bucket.
Anyone who can push a branch to this repository can change the workflow and read its secrets.

## Tests

```sh
npm test
```
