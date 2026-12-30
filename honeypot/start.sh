#!/bin/bash
# Starts the decoy web server, then hands over to the stock CrowdSec entrypoint.
# Only the Central API credentials are persisted, so restarts keep the same engine
# identity. The database stays on local disk: SQLite is unreliable on /home (SMB).
set -e

STATE_DIR=${STATE_DIR:-/home/honeypot}
CREDS=/etc/crowdsec/online_api_credentials.yaml

if [ ! -e /etc/crowdsec/config.yaml ]; then
    mkdir -p /etc/crowdsec
    cp -a /staging/etc/crowdsec/. /etc/crowdsec/
fi

mkdir -p "$STATE_DIR"
if [ -s "$STATE_DIR/online_api_credentials.yaml" ]; then
    cp "$STATE_DIR/online_api_credentials.yaml" "$CREDS"
    # Tells the stock entrypoint that registration has already happened.
    yq e -i ".api.server.online_client.credentials_path = \"$CREDS\"" /etc/crowdsec/config.yaml
else
    (
        for _ in $(seq 60); do
            sleep 10
            if grep -q '^password:' "$CREDS" 2>/dev/null; then
                cp "$CREDS" "$STATE_DIR/online_api_credentials.yaml"
                break
            fi
        done
    ) &
fi

mkdir -p /var/log/nginx /run/nginx
touch /var/log/nginx/access.log
nginx

# Keeps the log from filling the disk.
(while sleep 3600; do
    [ "$(stat -c %s /var/log/nginx/access.log)" -gt 104857600 ] && : > /var/log/nginx/access.log
done) &

exec /bin/bash /docker_start.sh
