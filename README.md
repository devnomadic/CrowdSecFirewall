# CrowdSec firewall on Cloudflare Workers

[![deploy](https://github.com/devnomadic/CrowdSecFirewall/actions/workflows/deploy.yml/badge.svg)](https://github.com/devnomadic/CrowdSecFirewall/actions/workflows/deploy.yml)
[![deploy-honeypot](https://github.com/devnomadic/CrowdSecFirewall/actions/workflows/deploy-honeypot.yml/badge.svg)](https://github.com/devnomadic/CrowdSecFirewall/actions/workflows/deploy-honeypot.yml)
[![SonarQube](https://github.com/devnomadic/CrowdSecFirewall/actions/workflows/sonarqube.yml/badge.svg)](https://github.com/devnomadic/CrowdSecFirewall/actions/workflows/sonarqube.yml)
[![SonarQube OSS](https://github.com/devnomadic/CrowdSecFirewall/actions/workflows/sonarqube-oss.yml/badge.svg)](https://github.com/devnomadic/CrowdSecFirewall/actions/workflows/sonarqube-oss.yml)

<a href="https://www.abuseipdb.com/user/200864" title="AbuseIPDB is an IP address blacklist for webmasters and sysadmins to report IP addresses engaging in abusive behavior on their networks">
  <img src="https://www.abuseipdb.com/contributor/200864.svg?theme=dark" alt="AbuseIPDB Contributor Badge" width="261" height="65">
</a>

Blocks requests from IPs on a CrowdSec Console blocklist with a `403`. Terraform manages all
Cloudflare resources. Designed for the Workers Free plan.

- `src/worker.js`: checks each request, and syncs the list on a cron trigger
- `src/reporter.js`: optionally reports probing IPs to AbuseIPDB and CrowdSec
- `terraform/`: KV namespaces, Workers, cron trigger, routes; `terraform/honeypot/` for Azure
- [honeypot/](honeypot/README.md): optional decoy site on Azure that reports attackers to CrowdSec and AbuseIPDB

## Infrastructure

```mermaid
flowchart LR
    visitor([Visitor])
    scanner([Scanners and bots])
    origin[(Origin server)]

    subgraph cf["Cloudflare"]
        route["Workers routes<br/>(proxied zone)"]
        cron["Cron trigger<br/>hourly at :17"]
        worker["Worker<br/>crowdsec-firewall"]
        kv[("Workers KV<br/>list, meta")]
        reporter["Worker<br/>crowdsec-firewall-reporter"]
        reported[("Workers KV<br/>reported IPs, CrowdSec login")]
    end

    subgraph az["Azure (optional honeypot)"]
        honeypot["App Service B1<br/>nginx decoy + CrowdSec engine"]
        vault[("Key Vault<br/>engine credentials")]
    end

    subgraph ext["Reporting and blocklists"]
        console["CrowdSec Console<br/>Raw IP List integration"]
        capi["CrowdSec<br/>Central API"]
        abuse["AbuseIPDB"]
    end

    visitor -->|HTTPS request| route
    route --> worker
    worker -->|IP listed: 403| visitor
    worker -->|otherwise: forward| origin

    cron -->|starts sync| worker
    worker -->|"pull list, at most once per 24 h"| console
    worker <-->|read and write list| kv

    worker -->|"failed requests<br/>(service binding)"| reporter
    reporter <--> reported
    reporter -->|"signals, if enabled"| capi
    reporter -->|"reports, if enabled"| abuse

    scanner -->|probes the decoy| honeypot
    honeypot <--> vault
    honeypot -->|attack signals| capi
    honeypot -->|"reports, if key set"| abuse
```

| Part | Runs on | What it does |
| --- | --- | --- |
| Firewall Worker | Cloudflare | Blocks listed IPs and passes failed requests to the reporter |
| Reporting Worker | Cloudflare, no public route | Matches probes. [Logs only until enabled](#report-probes-to-abuseipdb-and-crowdsec) |
| [Honeypot](honeypot/README.md) | Azure App Service | Optional, separate from the firewall. Its CrowdSec engine detects attacks on a decoy site |

Responses from the origin return to the visitor through Cloudflare.

### Deployment

```mermaid
flowchart LR
    gha["GitHub Actions"]
    state[("R2 bucket<br/>Terraform state")]
    cf["Cloudflare<br/>Workers, KV, routes, cron"]
    ghcr["ghcr.io<br/>honeypot image"]
    az["Azure<br/>App Service, Key Vault"]

    gha -->|"deploy: terraform"| cf
    gha -->|"deploy-honeypot: push image"| ghcr
    gha -->|"deploy-honeypot: terraform"| az
    ghcr -->|pull image| az
    gha <-->|state for both| state
```

Both workflows run `terraform plan` on pull requests to `main`, and apply only from `main`.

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

5. **Route failure mode**: decide what happens once the Free plan's daily request limit is used
   up, and set it on each route in the dashboard. The Terraform provider has no setting for it.
   - *Fail open* keeps the site up, but requests skip the firewall until the limit resets. Anyone
     who sends enough requests can use up the limit on purpose.
   - *Fail closed* never skips the firewall, but visitors get error 1027 until the reset.

   Choose *Fail open* if uptime matters more than blocking. The Workers Paid plan has no daily
   request limit.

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

## Report probes to AbuseIPDB and CrowdSec

The firewall passes each failed request (status 400 or higher) to a second Worker: IP, path and
status only. That Worker matches probes for `.env`, `.git`, credential and `wp-config.php` files,
PHPUnit exploits, and WordPress paths that return 404. The rules are in `src/reporter.js`.

Both start in **log-only** mode. The logs show `would report <ip> to ...`.

1. Check those logs for a few days.
2. Set the variable `ABUSEIPDB_REPORTING` to `true`. The key is the `ABUSEIPDB_API_KEY`
   repository secret, shared with the honeypot.
3. For CrowdSec, set the variable `CROWDSEC_REPORTING` to `true`. No key is needed: the Worker
   registers itself and keeps its login in KV.
4. Run the `deploy` workflow.

The CrowdSec signals use this Worker's own scenario names (`custom/http-*`) and follow the
[CrowdSec Python SDK](https://github.com/crowdsecurity/python-capi-sdk). CrowdSec asks to be
contacted to register custom scenarios, so do that and read their terms before enabling it.

- Each IP is reported at most about once a day. Addresses in `ALLOWLIST` are never forwarded.
- Being on the blocklist is not enough: a blocked IP is reported only if it also requested a probe path.
- A site that answers 200 for missing pages produces no reports for them.
- Read the [reporting policy](https://www.abuseipdb.com/reporting-policy) before enabling it.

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

## Code analysis

Two SonarQube workflows run the tests with coverage and scan the repository.

| Workflow | Runs on | Needs | Results |
| --- | --- | --- | --- |
| `sonarqube.yml` (SonarQube Cloud) | `main` and pull requests into `main` | `SONAR_TOKEN` secret | sonarcloud.io |
| `sonarqube-oss.yml` (Community Build) | pushes to `main`, `develop`, `feature/*`, `bugfix/*`, `copilot/*` | nothing | run summary and `sonarqube-oss-report` artifact |

SonarQube Cloud needs a one-time setup, described at the top of `.github/workflows/sonarqube.yml`.
