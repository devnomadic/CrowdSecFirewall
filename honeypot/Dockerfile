# Decoy web server and CrowdSec Security Engine in one container.
FROM crowdsecurity/crowdsec:v1.8.3

RUN apk add --no-cache curl nginx openssh

# App Service's browser SSH signs in with this fixed password. It reaches port 2222 over
# the platform's internal network only; the public site is served from port 80.
RUN echo 'root:Docker!' | chpasswd

COPY nginx.conf /etc/nginx/http.d/default.conf
COPY site/ /srv/decoy/
COPY acquis.yaml /staging/etc/crowdsec/acquis.d/decoy.yaml
COPY abuseipdb.yaml /staging/etc/crowdsec/notifications/abuseipdb.yaml
COPY sshd_config /etc/ssh/sshd_config
COPY start.sh /start.sh
RUN chmod 0755 /start.sh

ENV COLLECTIONS="crowdsecurity/nginx crowdsecurity/wordpress" \
    SCENARIOS="crowdsecurity/http-bf-wordpress_bf_xmlrpc" \
    CROWDSEC_BYPASS_DB_VOLUME_CHECK="true"

EXPOSE 80 2222
ENTRYPOINT ["/start.sh"]
