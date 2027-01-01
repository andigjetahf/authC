#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# generate-keys.sh (authC — CT 142)
# Gjeneron ciftin e celesave asimetrike per firmosjen e Access JWT:
#   - ed25519 (parazgjedhje -> EdDSA, e shpejte dhe e sigurt)
#   - rsa     (RSA 2048    -> RS256)
#
# Perdorimi:
#   ./scripts/generate-keys.sh [ed25519|rsa] [output_dir]
# ==============================================================================

ALG="${1:-ed25519}"
OUT_DIR="${2:-./keys}"
KID="klubet-$(date -u +%Y%m%d)"

mkdir -p "$OUT_DIR"
umask 077

PRIV_PATH="${OUT_DIR}/jwt_private.pem"
PUB_PATH="${OUT_DIR}/jwt_public.pem"

if [[ -f "$PRIV_PATH" || -f "$PUB_PATH" ]]; then
  echo "[authC keys] Celesat ekzistojne tashme ne ${OUT_DIR}. Hiqini ose perdorni nje dosje tjeter."
  exit 1
fi

case "$ALG" in
  ed25519|EdDSA)
    openssl genpkey -algorithm ED25519 -out "$PRIV_PATH"
    openssl pkey -in "$PRIV_PATH" -pubout -out "$PUB_PATH"
    ;;
  rsa|RS256)
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$PRIV_PATH"
    openssl pkey -in "$PRIV_PATH" -pubout -out "$PUB_PATH"
    ;;
  *)
    echo "Algoritmi i panjohur: ${ALG}. Perdorni 'ed25519' ose 'rsa'."
    exit 1
    ;;
esac

chmod 600 "$PRIV_PATH"
chmod 644 "$PUB_PATH"

PRIV_ESCAPED="$(awk '{printf "%s\\n", $0}' "$PRIV_PATH")"
PUB_ESCAPED="$(awk '{printf "%s\\n", $0}' "$PUB_PATH")"

echo "[authC keys] U gjeneruan me sukses (${ALG}):"
echo "  - Private: ${PRIV_PATH} (MOS E BEJ COMMIT NE GIT!)"
echo "  - Public:  ${PUB_PATH}"
echo ""
echo "Vendosni keto vlera ne skedarin .env te CT 142 (authC):"
echo "JWT_KEY_ID=${KID}"
echo "JWT_PRIVATE_KEY_PEM=\"${PRIV_ESCAPED}\""
echo "JWT_PUBLIC_KEY_PEM=\"${PUB_ESCAPED}\""
