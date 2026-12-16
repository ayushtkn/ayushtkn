# --- Polaris credential rotation via Vault ---
ROTATION_INTERVAL=86400
POLARIS_URL="http://polaris:8181"
VAULT_ADDR="http://vault:8200"
KUBE_TOKEN_FILE="/var/run/secrets/kubernetes.io/serviceaccount/token"

rotate_polaris_credential() {
  [ -f "$KUBE_TOKEN_FILE" ] || return 1

  # Authenticate to Vault via K8s SA token
  KUBE_JWT=$(cat "$KUBE_TOKEN_FILE")
  VAULT_RESP=$(curl -sf -X POST "${VAULT_ADDR}/v1/auth/kubernetes/login" \
    -d "{\"role\":\"hive-hs2\",\"jwt\":\"${KUBE_JWT}\"}") || return 1
  VAULT_TOKEN=$(echo "$VAULT_RESP" | grep -o '"client_token":"[^"]*"' | cut -d'"' -f4)
  [ -n "$VAULT_TOKEN" ] || return 1

  # Read current credential + metadata from Vault
  HIVE_SECRET=$(curl -sf -H "X-Vault-Token: ${VAULT_TOKEN}" \
    "${VAULT_ADDR}/v1/secret/data/hive") || return 1
  CURRENT_CRED=$(echo "$HIVE_SECRET" | grep -o '"polaris-credential":"[^"]*"' | cut -d'"' -f4)
  VAULT_VERSION=$(echo "$HIVE_SECRET" | grep -o '"version":[0-9]*' | head -1 | cut -d: -f2)

  # Check metadata for last rotation timestamp
  HIVE_META=$(curl -sf -H "X-Vault-Token: ${VAULT_TOKEN}" \
    "${VAULT_ADDR}/v1/secret/metadata/hive") || return 1
  LAST_ROTATED=$(echo "$HIVE_META" | grep -o '"rotated-at":"[^"]*"' | cut -d'"' -f4)
  NOW=$(date +%s)

  if [ -n "$LAST_ROTATED" ] && [ "$((NOW - LAST_ROTATED))" -lt "$ROTATION_INTERVAL" ]; then
    # Credential is fresh — use as-is
    export POLARIS_CREDENTIAL="$CURRENT_CRED"
    return 0
  fi

  # Credential is stale — rotate via Polaris API
  # Read admin creds from Vault
  ADMIN_SECRET_JSON=$(curl -sf -H "X-Vault-Token: ${VAULT_TOKEN}" \
    "${VAULT_ADDR}/v1/secret/data/polaris") || return 1
  ADMIN_ID=$(echo "$ADMIN_SECRET_JSON" | grep -o '"admin-client-id":"[^"]*"' | cut -d'"' -f4)
  ADMIN_SEC=$(echo "$ADMIN_SECRET_JSON" | grep -o '"admin-client-secret":"[^"]*"' | cut -d'"' -f4)
  [ -n "$ADMIN_ID" ] && [ -n "$ADMIN_SEC" ] || return 1

  POLARIS_TOKEN=$(curl -sf "${POLARIS_URL}/api/catalog/v1/oauth/tokens" \
    -d "grant_type=client_credentials&client_id=${ADMIN_ID}&client_secret=${ADMIN_SEC}&scope=PRINCIPAL_ROLE:ALL" \
    | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4) || return 1
  [ -n "$POLARIS_TOKEN" ] || return 1

  RESP=$(curl -sf -X POST \
    -H "Authorization: Bearer $POLARIS_TOKEN" \
    "${POLARIS_URL}/api/management/v1/principals/hive_hs2/rotate") || return 1
  NEW_ID=$(echo "$RESP" | grep -o '"clientId":"[^"]*"' | head -1 | cut -d'"' -f4)
  NEW_SEC=$(echo "$RESP" | grep -o '"clientSecret":"[^"]*"' | head -1 | cut -d'"' -f4)
  [ -n "$NEW_ID" ] && [ -n "$NEW_SEC" ] || return 1

  NEW_CRED="${NEW_ID}:${NEW_SEC}"

  # Write rotated credential to Vault (ESO syncs to K8s Secret within 1m)
  curl -sf -X POST -H "X-Vault-Token: ${VAULT_TOKEN}" \
    -H "Content-Type: application/json" \
    "${VAULT_ADDR}/v1/secret/data/hive" \
    -d "{\"data\":{\"aws-access-key\":\"$(echo "$HIVE_SECRET" | grep -o '"aws-access-key":"[^"]*"' | cut -d'"' -f4)\",\"aws-secret-key\":\"$(echo "$HIVE_SECRET" | grep -o '"aws-secret-key":"[^"]*"' | cut -d'"' -f4)\",\"polaris-credential\":\"${NEW_CRED}\"}}" \
    >/dev/null || return 1

  # Update metadata with rotation timestamp
  curl -sf -X POST -H "X-Vault-Token: ${VAULT_TOKEN}" \
    -H "Content-Type: application/json" \
    "${VAULT_ADDR}/v1/secret/metadata/hive" \
    -d "{\"custom_metadata\":{\"rotated-at\":\"${NOW}\"}}" \
    >/dev/null || true

  export POLARIS_CREDENTIAL="$NEW_CRED"
}

# Attempt rotation; fall back to env var from secretKeyRef if Vault is unreachable
rotate_polaris_credential || true

# Expand credential into hive-site.xml (operator writes it root-owned)
if [ -n "${POLARIS_CREDENTIAL:-}" ]; then
  OVERLAY="/tmp/hive-conf-overlay"
  mkdir -p "$OVERLAY"
  cp /opt/hive/conf/*.xml "$OVERLAY/" 2>/dev/null || true
  cp /opt/hive/conf/*.properties "$OVERLAY/" 2>/dev/null || true
  sed -i "s|\$POLARIS_CREDENTIAL|${POLARIS_CREDENTIAL}|g" "$OVERLAY/hive-site.xml"
  export HIVE_CONF_DIR="$OVERLAY"
fi

# --- Ranger classloader isolation ---
IMPL_DIR="${HIVE_HOME}/lib/ranger-hive-plugin-impl"
if [ ! -d "${IMPL_DIR}" ]; then
  mkdir -p "${IMPL_DIR}"
  shopt -s nullglob
  for jar in "${HIVE_HOME}/lib"/ranger-*.jar "${HIVE_HOME}/lib"/ugsync-*.jar \
             "${HIVE_HOME}/lib"/gethostname4j-*.jar "${HIVE_HOME}/lib"/nashorn-core-*.jar \
             "${HIVE_HOME}/lib"/jersey-client-2*.jar "${HIVE_HOME}/lib"/jersey-common-2*.jar \
             "${HIVE_HOME}/lib"/jersey-media-json-jackson-2*.jar "${HIVE_HOME}/lib"/jersey-entity-filtering-2*.jar \
             "${HIVE_HOME}/lib"/jakarta.ws.rs-api-*.jar; do
    base=$(basename "$jar")
    case "$base" in
      ranger-hive-plugin-shim-*|ranger-plugin-classloader-*)
        ;;
      *)
        mv -f "$jar" "${IMPL_DIR}/"
        ;;
    esac
  done
  shopt -u nullglob
fi
