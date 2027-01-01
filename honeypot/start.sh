#!/bin/bash
# Starts the decoy web server, then hands over to the stock CrowdSec entrypoint.
# The Central API credentials are kept in Key Vault, reached with the app's managed
# identity, so a recreated app is still the same engine to CrowdSec.
set -e

CREDS=/etc/crowdsec/online_api_credentials.yaml
SECRET=crowdsec-capi-credentials
VAULT_ATTEMPTS=${VAULT_ATTEMPTS:-30}
RETRY_SECONDS=${RETRY_SECONDS:-10}

# Calls the vault and prints the HTTP status; the response body goes to $1.
vault() {
    local out=$1 token
    shift
    token=$(curl -sf -H "X-IDENTITY-HEADER: $IDENTITY_HEADER" \
        "$IDENTITY_ENDPOINT?resource=https://vault.azure.net&api-version=2019-08-01" |
        yq -p=json -r '.access_token') || { echo 000; return; }
    curl -s -o "$out" -w '%{http_code}' -H "Authorization: Bearer $token" "$@" \
        "${KEY_VAULT_URL%/}/secrets/$SECRET?api-version=7.4" || true
}

# Returns 0 if credentials were restored, 1 if the vault has none yet.
restore() {
    local body status
    body=$(mktemp)
    for _ in $(seq "$VAULT_ATTEMPTS"); do
        status=$(vault "$body")
        case $status in
        200)
            (umask 077 && yq -p=json -r '.value' "$body" >"$CREDS")
            rm -f "$body"
            return 0
            ;;
        404)
            rm -f "$body"
            return 1
            ;;
        esac
        # A new app's access to the vault can take a little while to apply.
        echo "Key Vault read returned $status, retrying"
        sleep "$RETRY_SECONDS"
    done
    # Registering now would replace the saved identity, so stop instead.
    echo "Cannot read Key Vault; giving up"
    exit 1
}

# Waits for CrowdSec to register, then stores the new credentials.
save() {
    local body status
    for _ in $(seq 60); do
        sleep "$RETRY_SECONDS"
        grep -q '^password:' "$CREDS" 2>/dev/null || continue
        body=$(mktemp)
        status=$(CREDS=$CREDS yq -n -o=json '.value = load_str(strenv(CREDS))' |
            vault "$body" -X PUT -H 'Content-Type: application/json' --data-binary @-)
        rm -f "$body"
        if [[ "$status" = 200 ]]; then
            echo "Engine credentials saved to Key Vault"
            return
        fi
        echo "Key Vault write returned $status, retrying"
    done
    echo "Engine credentials were NOT saved to Key Vault"
}

if [[ ! -e /etc/crowdsec/config.yaml ]]; then
    mkdir -p /etc/crowdsec
    cp -a /staging/etc/crowdsec/. /etc/crowdsec/
fi

if [[ -n "$KEY_VAULT_URL" ]]; then
    if restore; then
        # Tells the stock entrypoint that registration has already happened.
        yq e -i ".api.server.online_client.credentials_path = \"$CREDS\"" /etc/crowdsec/config.yaml
    else
        save &
    fi
fi

# Requests from these addresses are never treated as attacks.
if [[ -n "$ALLOWLIST" ]]; then
    mkdir -p /etc/crowdsec/parsers/s02-enrich
    # $all belongs to yq, so the shell must not expand it.
    # shellcheck disable=SC2016
    yq -n '.name = "decoy/allowlist" | .description = "Own addresses" |
        .whitelist.reason = "own address" |
        (strenv(ALLOWLIST) | split(",")) as $all |
        .whitelist.ip = [$all[] | select(contains("/") | not)] |
        .whitelist.cidr = [$all[] | select(contains("/"))]' \
        >/etc/crowdsec/parsers/s02-enrich/decoy-allowlist.yaml
fi

# Only alerts from this engine's own scenarios reach profiles, so IPs from downloaded
# blocklists are never reported. The CrowdSec test scenario makes no ban, so it is not either.
if [[ -n "$ABUSEIPDB_API_KEY" ]]; then
    notify=/etc/crowdsec/notifications/abuseipdb.yaml
    yq -i '.headers.Key = strenv(ABUSEIPDB_API_KEY)' "$notify"
    if [[ -n "$ABUSEIPDB_URL" ]]; then # for tests
        yq -i '.url = strenv(ABUSEIPDB_URL)' "$notify"
    fi
    chmod 600 "$notify"
    yq -i 'select(.name == "default_ip_remediation").notifications = ["abuseipdb"]' \
        /etc/crowdsec/profiles.yaml
    echo "AbuseIPDB reporting enabled"
fi

# Requests forwarded by the firewall, analysed like the decoy's own log. The key goes into two
# config files, so only plain characters are accepted.
rm -f /etc/nginx/ingest.d/ingest.conf /etc/crowdsec/acquis.d/ingest.yaml
if [[ "$INGEST_KEY" =~ ^[A-Za-z0-9_-]{32,}$ ]]; then
    mkdir -p /etc/nginx/ingest.d /etc/crowdsec/acquis.d
    (umask 077 && cat >/etc/nginx/ingest.d/ingest.conf <<EOF
location = /ingest {
    access_log off;
    client_max_body_size 16k;
    if (\$http_x_ingest_key != "$INGEST_KEY") {
        return 404;
    }
    proxy_pass http://127.0.0.1:8081;
}
EOF
    )
    (umask 077 && cat >/etc/crowdsec/acquis.d/ingest.yaml <<EOF
source: http
listen_addr: 127.0.0.1:8081
path: /ingest
auth_type: headers
headers:
  X-Ingest-Key: "$INGEST_KEY"
transform: JsonExtractUnescape(evt.Line.Raw, "log")
labels:
  type: nginx
EOF
    )
    echo "Forwarded requests enabled"
elif [[ -n "$INGEST_KEY" ]]; then
    echo "INGEST_KEY ignored: use at least 32 letters, digits, - or _"
fi

mkdir -p /var/log/nginx /run/nginx
touch /var/log/nginx/access.log
nginx

# Keeps the log from filling the disk.
(while sleep 3600; do
    [[ "$(stat -c %s /var/log/nginx/access.log)" -gt 104857600 ]] && : > /var/log/nginx/access.log
done) &

exec /bin/bash /docker_start.sh
