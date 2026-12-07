#!/usr/bin/env bash
# Interop with SimpleSAMLphp as a SAML identity provider (#88): signed and
# encrypted assertions, signed metadata refreshed on a schedule, and the
# IdP's signing key rotated mid-run through metadata that announces the
# next certificate first. It makes a throwaway CA and one TLS certificate
# for localhost and 127.0.0.1, starts SimpleSAMLphp behind Apache's TLS on
# https://localhost:9443 with its metadata and certificate directories
# mounted from a work directory, and runs TestSimpleSAMLphp in
# cmd/authz/internal/interop, which writes the IdP's and the gateway's
# metadata there and changes them while it runs. SimpleSAMLphp reads its
# metadata on every request, so a change applies at once.
# .github/workflows/interop.yml runs it.
#
# The image is the community SimpleSAMLphp test IdP, pinned by digest
# (SimpleSAMLphp 1.19.9 on PHP 8.2).
#
# Needs: go, curl, docker. Uses ports 9443 and 8080.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${SIMPLESAMLPHP_IMAGE:-docker.io/kenchan0130/simplesamlphp@sha256:3c6ed4b8c6bdc86bb131c802ddc35f6311cb91df7f8412f50b8f159c4c19fab0}"
SSP_URL="https://localhost:9443"
CONTAINER="authz-interop-simplesamlphp"
WORK="$(mktemp -d)"

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

ssp_logs() { docker logs --tail 200 "$CONTAINER" 2>&1 || true; }

(cd "$ROOT" && go build -o "$WORK/authz" ./cmd/authz)
"$WORK/authz" fakeidp gencert -dir "$WORK/certs" -hosts localhost,127.0.0.1 >/dev/null
# Read by Apache's user in the container, and the test writes the IdP's
# metadata and keys into ssp/ for www-data to read: throwaway keys only.
mkdir -p "$WORK/ssp/metadata" "$WORK/ssp/cert"
chmod 755 "$WORK" "$WORK/certs" "$WORK/ssp" "$WORK/ssp/metadata" "$WORK/ssp/cert"
chmod 644 "$WORK/certs/ca.pem" "$WORK/certs/tls.pem" "$WORK/certs/tls-key.pem"
cat >"$WORK/ssl.conf" <<'EOF'
Listen 9443
<VirtualHost *:9443>
    ServerName localhost
    SSLEngine on
    SSLCertificateFile /certs/tls.pem
    SSLCertificateKeyFile /certs/tls-key.pem
    DocumentRoot /var/www/simplesamlphp
    Alias /simplesaml /var/www/simplesamlphp/www
    <Directory /var/www/simplesamlphp/www>
        Require all granted
    </Directory>
</VirtualHost>
EOF
chmod 644 "$WORK/ssl.conf"
# Until the test writes its own, an IdP with no SP: enough to answer.
cat >"$WORK/ssp/metadata/saml20-idp-hosted.php" <<'EOF'
<?php
$metadata['urn:authz:interop:starting'] = ['host' => '__DEFAULT__', 'privatekey' => 'server.pem', 'certificate' => 'server.crt', 'auth' => 'example-userpass'];
EOF
echo '<?php' >"$WORK/ssp/metadata/saml20-sp-remote.php"
chmod 644 "$WORK/ssp/metadata/"*.php
docker run --rm --entrypoint sh "$IMAGE" -c 'cat /var/www/simplesamlphp/cert/server.crt' >"$WORK/ssp/cert/server.crt"
docker run --rm --entrypoint sh "$IMAGE" -c 'cat /var/www/simplesamlphp/cert/server.pem' >"$WORK/ssp/cert/server.pem"
chmod 644 "$WORK/ssp/cert/"*

docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" --network host \
  -v "$WORK/certs:/certs:ro" \
  -v "$WORK/ssl.conf:/etc/apache2/sites-enabled/ssl.conf:ro" \
  -v "$WORK/ssp/metadata:/var/www/simplesamlphp/metadata:ro" \
  -v "$WORK/ssp/cert:/var/www/simplesamlphp/cert:ro" \
  -e SIMPLESAMLPHP_IDP_BASE_URL="$SSP_URL/simplesaml/" \
  -e SIMPLESAMLPHP_SP_ENTITY_ID=unused -e SIMPLESAMLPHP_SP_ASSERTION_CONSUMER_SERVICE=unused \
  --entrypoint sh "$IMAGE" -c 'a2enmod ssl >/dev/null && exec docker-php-entrypoint apache2-foreground' >/dev/null

echo "waiting for SimpleSAMLphp at $SSP_URL"
for i in $(seq 1 60); do
  if curl -sf --cacert "$WORK/certs/ca.pem" -o /dev/null "$SSP_URL/simplesaml/saml2/idp/metadata.php"; then
    break
  fi
  if [ "$i" = 60 ]; then echo "SimpleSAMLphp did not start in 60s"; ssp_logs; exit 1; fi
  sleep 1
done

export SIMPLESAMLPHP_URL="$SSP_URL" SIMPLESAMLPHP_DIR="$WORK/ssp" INTEROP_CA="$WORK/certs/ca.pem"
export INTEROP_TLS_CERT="$WORK/certs/tls.pem" INTEROP_TLS_KEY="$WORK/certs/tls-key.pem"
cd "$ROOT"
if ! go test -tags interop -count=1 -v -run '^TestSimpleSAMLphp' "$@" ./cmd/authz/internal/interop; then
  echo "--- SimpleSAMLphp log"
  ssp_logs
  exit 1
fi
