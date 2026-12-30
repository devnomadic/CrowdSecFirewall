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
        if [ "$status" = 200 ]; then
            echo "Engine credentials saved to Key Vault"
            return
        fi
        echo "Key Vault write returned $status, retrying"
    done
    echo "Engine credentials were NOT saved to Key Vault"
}

if [ ! -e /etc/crowdsec/config.yaml ]; then
    mkdir -p /etc/crowdsec
    cp -a /staging/etc/crowdsec/. /etc/crowdsec/
fi

if [ -n "$KEY_VAULT_URL" ]; then
    if restore; then
        # Tells the stock entrypoint that registration has already happened.
        yq e -i ".api.server.online_client.credentials_path = \"$CREDS\"" /etc/crowdsec/config.yaml
    else
        save &
    fi
fi

mkdir -p /var/log/nginx /run/nginx
touch /var/log/nginx/access.log
nginx

# Keeps the log from filling the disk.
(while sleep 3600; do
    [ "$(stat -c %s /var/log/nginx/access.log)" -gt 104857600 ] && : > /var/log/nginx/access.log
done) &

exec /bin/bash /docker_start.sh
