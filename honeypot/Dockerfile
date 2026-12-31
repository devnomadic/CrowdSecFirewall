# Decoy web server and CrowdSec Security Engine in one container.
FROM crowdsecurity/crowdsec:v1.8.3

RUN apk add --no-cache curl nginx

COPY nginx.conf /etc/nginx/http.d/default.conf
COPY site/ /srv/decoy/
COPY acquis.yaml /staging/etc/crowdsec/acquis.d/decoy.yaml
COPY abuseipdb.yaml /staging/etc/crowdsec/notifications/abuseipdb.yaml
COPY start.sh /start.sh
RUN chmod 0755 /start.sh

ENV COLLECTIONS="crowdsecurity/nginx crowdsecurity/wordpress" \
    SCENARIOS="crowdsecurity/http-bf-wordpress_bf_xmlrpc" \
    CROWDSEC_BYPASS_DB_VOLUME_CHECK="true"

EXPOSE 80
ENTRYPOINT ["/start.sh"]
