# The web front end of mailServerChecker in a minimal container.
#
# The easiest path is `docker compose up -d --build` / `docker compose down`. By
# hand:
#
#   docker build -t mailserverchecker-web .
#   # Open by default (no token, no users): anyone who reaches the port uses it
#   # -- the convenient shape on a trusted LAN:
#   docker run --rm -p 8461:8461 mailserverchecker-web
#   # Closed with a token (every /api request carries X-Auth-Token):
#   docker run --rm -p 8461:8461 \
#       -e MAIL_SERVER_CHECKER_WEB_TOKEN=a-secret mailserverchecker-web
#
# Detection plugins, your own roots and your own policy enter by volumes +
# variables, like the CLI (--plugin-dir, --ca-bundle, --config):
#   -v $PWD/my-plugins:/plugins:ro -e MAIL_SERVER_CHECKER_WEB_PLUGIN_DIR=/plugins
#   -v $PWD/roots.pem:/roots.pem:ro -e MAIL_SERVER_CHECKER_WEB_CA_BUNDLE=/roots.pem
#   -v $PWD/policy.json:/policy.json:ro -e MAIL_SERVER_CHECKER_CONFIG=/policy.json
#   -e MAIL_SERVER_CHECKER_WEB_NO_TRUST=1       (do not evaluate certificate trust)
#   -e MAIL_SERVER_CHECKER_WEB_ALLOW_ACTIVE=1   (let the form ask for --active:
#                                                crafted, possibly disruptive probes)
#
# The service scans whatever the container can reach: published without a token it
# is an SSRF machine. Use it on an internal network or behind your TLS proxy. For
# public exposure, harden the edge:
#   -e MAIL_SERVER_CHECKER_WEB_TOKEN=...          (require X-Auth-Token on the API)
#   -e MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1    (refuse every internal host the scan
#                                                  would contact: targets, MX, SRV,
#                                                  mta-sts, OCSP/CRL/AIA URLs...)
# and start the container with no route to your private ranges (egress-controlled
# --network), which is the only hard guarantee against SSRF.

FROM python:3.13-alpine

# ca-certificates gives /etc/ssl/cert.pem, the system trust store the scanner
# validates chains against by default (override with MAIL_SERVER_CHECKER_WEB_CA_BUNDLE
# or switch off with MAIL_SERVER_CHECKER_WEB_NO_TRUST=1). It is the one OS package;
# the tool itself pulls nothing (its dependencies are empty by design).
RUN apk add --no-cache ca-certificates

WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY mail_server_checker/ mail_server_checker/
RUN pip install --no-cache-dir . && adduser -D msc
USER msc

EXPOSE 8461
# Liveness over the stdlib only -- the image ships no curl, and needs none. /healthz
# answers "ok" without reading the disk or needing the token.
HEALTHCHECK --interval=30s --timeout=3s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8461/healthz')"

CMD ["python", "-m", "mail_server_checker.web", "--host", "0.0.0.0", "--port", "8461"]
