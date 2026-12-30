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
   | `HONEYPOT_APP_NAME` | variable | A globally unique, ordinary-looking name |
   | `CROWDSEC_ENROLL_KEY` | secret | From step 2 |

## First deploy

1. Push to `main`, or run the `deploy-honeypot` workflow by hand.
2. In GitHub, open the `crowdsec-honeypot` package and set its visibility to **public**. New
   packages are private and Azure cannot pull them. Then restart the app. The image holds no
   secrets.
3. Accept the new engine in the CrowdSec Console.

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
