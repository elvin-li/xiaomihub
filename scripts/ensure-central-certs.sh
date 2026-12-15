#!/bin/sh
# Ensure data/local/central_service holds a matching ECDSA P-256 CA + device
# cert for vendor mosquitto (local bootstrap only; never touches identity/).
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"

usage() {
  echo "usage: ensure-central-certs.sh"
  echo "Write or skip-check the ECDSA P-256 bundle under data/local/central_service."
}

if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  echo "ensure-central-certs: unexpected argument '$1' (takes none)" >&2
  usage >&2
  exit 2
fi

command -v openssl >/dev/null 2>&1 || {
  echo "ensure-central-certs: openssl not found on PATH" >&2
  echo "ensure-central-certs: vendor mosquitto needs an ECDSA P-256 bundle (device.crt, device.key, ca.crt); nothing was written" >&2
  exit 1
}

DIR="${XH_CENTRAL_CERT_DIR:-$ROOT/data/local/central_service}"
case "$DIR" in
  */identity|*/identity/*|identity|identity/*)
    echo "ensure-central-certs: refusing to write certificates into identity/" >&2
    exit 1
    ;;
esac

mkdir -p "$DIR" || {
  echo "ensure-central-certs: cannot create $DIR; nothing was written" >&2
  exit 1
}

_is_p256_text() {
  case "$1" in
    *"ASN1 OID: prime256v1"*|*"NIST CURVE: P-256"*) return 0 ;;
    *) return 1 ;;
  esac
}

_is_p256_cert() {
  _t="$(openssl x509 -in "$1" -noout -text 2>/dev/null)" || return 1
  _is_p256_text "$_t"
}

_is_p256_key() {
  _t="$(openssl pkey -in "$1" -pubout 2>/dev/null | openssl pkey -pubin -noout -text 2>/dev/null)" || return 1
  _is_p256_text "$_t"
}

_pubkeys_match() {
  _c="$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null)" || return 1
  _k="$(openssl pkey -in "$2" -pubout 2>/dev/null)" || return 1
  [ -n "$_c" ] && [ "$_c" = "$_k" ]
}

_issued_by_ca() {
  openssl verify -CAfile "$2" "$1" >/dev/null 2>&1
}

bundle_ok() {
  [ -f "$1/device.crt" ] && [ -s "$1/device.crt" ] || return 1
  [ -f "$1/device.key" ] && [ -s "$1/device.key" ] || return 1
  [ -f "$1/ca.crt" ] && [ -s "$1/ca.crt" ] || return 1
  _is_p256_cert "$1/device.crt" || return 1
  _is_p256_cert "$1/ca.crt" || return 1
  _is_p256_key "$1/device.key" || return 1
  _pubkeys_match "$1/device.crt" "$1/device.key" || return 1
  _issued_by_ca "$1/device.crt" "$1/ca.crt" || return 1
  return 0
}

if bundle_ok "$DIR"; then
  echo "ensure-central-certs: existing ECDSA P-256 bundle is already valid"
  exit 0
fi

if command -v mktemp >/dev/null 2>&1; then
  STAGE="$(mktemp -d "$DIR/.cert-bootstrap.XXXXXX")" || {
    echo "ensure-central-certs: cannot create staging dir; dest left unchanged" >&2
    exit 1
  }
else
  STAGE="$DIR/.cert-bootstrap.$$"
  rm -rf "$STAGE"
  mkdir "$STAGE" || {
    echo "ensure-central-certs: cannot create $STAGE; dest left unchanged" >&2
    exit 1
  }
fi
chmod 0700 "$STAGE" || {
  rm -rf "$STAGE"
  echo "ensure-central-certs: cannot secure $STAGE; dest left unchanged" >&2
  exit 1
}
trap 'rm -rf "$STAGE"; exit 129' HUP
trap 'rm -rf "$STAGE"; exit 130' INT
trap 'rm -rf "$STAGE"; exit 143' TERM
trap 'rm -rf "$STAGE"' EXIT

run_ssl() {
  _what="$1"
  shift
  if ! openssl "$@" >/dev/null 2>"$STAGE/openssl.err"; then
    echo "ensure-central-certs: openssl failed ($_what)" >&2
    [ -s "$STAGE/openssl.err" ] && cat "$STAGE/openssl.err" >&2
    echo "ensure-central-certs: dest left unchanged" >&2
    exit 1
  fi
}

run_ssl "CA key" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -out "$STAGE/ca.key"
run_ssl "CA cert" req -new -x509 -batch -key "$STAGE/ca.key" -sha256 -days 3650 \
  -subj "/CN=xiaomihub-local-ca" -out "$STAGE/ca.crt"
run_ssl "device key" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -out "$STAGE/device.key"
run_ssl "device CSR" req -new -batch -key "$STAGE/device.key" \
  -subj "/CN=xiaomihub-local" -sha256 -out "$STAGE/device.csr"
run_ssl "device cert" x509 -req -in "$STAGE/device.csr" -CA "$STAGE/ca.crt" \
  -CAkey "$STAGE/ca.key" -CAcreateserial -days 3650 -sha256 \
  -out "$STAGE/device.crt"

# 0644 so OrbStack bind-mount + qemu-arm mosquitto can read the PKCS#8 key.
chmod 644 "$STAGE/ca.key" "$STAGE/device.key"
chmod 644 "$STAGE/ca.crt" "$STAGE/device.crt"

if ! bundle_ok "$STAGE"; then
  echo "ensure-central-certs: generated bundle failed its own check; dest left unchanged" >&2
  exit 1
fi

mv -f "$STAGE/ca.crt" "$DIR/ca.crt"
mv -f "$STAGE/ca.key" "$DIR/ca.key"
mv -f "$STAGE/device.crt" "$DIR/device.crt"
mv -f "$STAGE/device.key" "$DIR/device.key"

echo "ensure-central-certs: wrote ECDSA P-256 CA + device cert for mosquitto"
