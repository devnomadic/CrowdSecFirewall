# CrowdSec honeypot on Azure App Service (B1)

A decoy website with a CrowdSec Security Engine watching its logs. Attacks on it are reported to
CrowdSec. It runs apart from the firewall: do not put it behind the Cloudflare Worker route, or
listed IPs are blocked before they reach it.

```mermaid
flowchart LR
    bot([Scanners and bots]) --> web
    subgraph app["Azure App Service B1"]
        web["nginx<br/>decoy pages"] -->|access log| engine["CrowdSec<br/>Security Engine"]
    end
    engine -->|attack signals| cs["CrowdSec"]
    gha["GitHub Actions"] -.->|push image| ghcr["ghcr.io"]
    gha -.->|Terraform| app
    ghcr -.->|pull image| app
```

The decoy looks like a WordPress site with an exposed `.git` folder. The repository is fake and
holds no secrets.

It detects web attacks only (probing, scanning, login guessing). Reporting an IP does not
guarantee that it appears on your blocklist.

**Cost:** the B1 plan runs all the time and is billed all the time, roughly US$13 a month.
Check the price for your region.

## One-time setup

1. **Azure** (with the Azure CLI, signed in as an owner of the subscription). Replace
   `OWNER`, `REPO` and their numeric IDs, and pick a region:

   ```sh
   SUB=$(az account show --query id -o tsv)
   az provider register --namespace Microsoft.Web
   az provider register --namespace Microsoft.KeyVault
   az group create --name crowdsec-honeypot --location australiaeast

   APP_ID=$(az ad app create --display-name crowdsec-honeypot-deploy --query appId -o tsv)
   az ad sp create --id $APP_ID
   az role assignment create --assignee $APP_ID --role Contributor \
     --scope /subscriptions/$SUB/resourceGroups/crowdsec-honeypot

   for ENV in honeypot honeypot-plan; do
     az ad app federated-credential create --id $APP_ID --parameters "{
       \"name\": \"$ENV\",
       \"issuer\": \"https://token.actions.githubusercontent.com\",
       \"subject\": \"repo:OWNER@OWNER_ID/REPO@REPO_ID:environment:$ENV\",
       \"audiences\": [\"api://AzureADTokenExchange\"]
     }"
   done
   ```

   Repositories created, renamed or transferred after 15 July 2026 use the ID format above;
   older ones use `repo:OWNER/REPO:environment:NAME`. The IDs are in the repository page source
   (`octolytics-dimension-user_id` and `octolytics-dimension-repository_id`). If sign-in fails
   with a subject mismatch, copy the subject shown in the error into the federated credential.

2. **CrowdSec Console**: copy your enrollment key.

3. **GitHub**, in addition to the R2 and Cloudflare account settings from the main README:

   | Name | Type | Value |
   | --- | --- | --- |
   | `AZURE_CLIENT_ID` | variable | `$APP_ID` |
   | `AZURE_TENANT_ID` | variable | `az account show --query tenantId -o tsv` |
   | `AZURE_SUBSCRIPTION_ID` | variable | `$SUB` |
   | `HONEYPOT_APP_NAME` | variable | Ordinary-looking name; a random ending is added |
   | `HONEYPOT_GENERATION` | variable | Optional, defaults to `1`. See *Change the address* |
   | `CROWDSEC_ENROLL_KEY` | secret | From step 2 |
   | `ABUSEIPDB_API_KEY` | secret | Optional. See *Report to AbuseIPDB* |
   | `ALLOWLIST` | variable | Optional, shared with the firewall: your own IPs |

## First deploy

1. Push to `main`, or run the `deploy-honeypot` workflow by hand.
2. In GitHub, open the `crowdsec-honeypot` package and set its visibility to **public**. New
   packages are private and Azure cannot pull them. Then restart the app. The image holds no
   secrets.
3. Accept the new engine in the CrowdSec Console.

## Report to AbuseIPDB

With `ABUSEIPDB_API_KEY` set, each IP the engine bans is also reported to AbuseIPDB with the
scenario name and a category. Use a key of its own, so you can revoke it, and read the
[reporting policy](https://www.abuseipdb.com/reporting-policy) first.

- IPs from downloaded blocklists and the CrowdSec test request are not reported.
- Addresses in `ALLOWLIST` are never treated as attackers, so test from somewhere else.
- Anyone who breaks into the honeypot could read the key.

## SSH into the container

Sign in to Azure, then open **SSH** under *Development Tools* on the web app, or go to
`https://YOUR-APP-NAME.scm.azurewebsites.net/webssh/host`. Then, for example:

```sh
cscli alerts list
cscli metrics
```

Anyone who can sign in to the app's management site gets a root shell. Port 2222 is not
published on the public site.

## Change the address

Set `HONEYPOT_GENERATION` to a new value (for example `2`) and run the workflow. The app is
replaced by one with a new random ending, with a short outage.

The engine stays the same in CrowdSec: its credentials are in Key Vault, which is not replaced.
The app reads and writes them with its system-assigned identity.

**Security tradeoff:** anyone who breaks into the honeypot can use that identity to read or
overwrite secrets in this vault. Keep nothing else in it. If you suspect a break-in, delete the
secret, restart the app and remove the old engine in the CrowdSec Console.

## Check it works

Request a few dozen missing pages from another network, then look in the Console for an alert:

```sh
for i in $(seq 30); do curl -s -o /dev/null https://YOUR-APP-HOSTNAME/missing-$i.php; done
```

This reports your own public IP to CrowdSec, so use a connection you do not mind flagging.

## Remove it

```sh
az group delete --name crowdsec-honeypot
```
