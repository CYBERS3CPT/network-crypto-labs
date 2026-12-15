#!/usr/bin/env bash
# make-certs.sh — regenerate the five certificates in certs/.
#
# You do not need to run this. The certificates are committed, because the
# exercise is reading them, not making them. It is here so you can see exactly
# what each one is, and so nobody has to trust a binary blob they cannot
# reproduce.
#
# Everything here is self-signed, uses throwaway keys, and names hosts in
# example.internal. The private keys are written to a temporary directory and
# deleted; only the certificates (which are public by design) are kept.
#
# Needs: openssl. Any 1.1.1+ will do; 3.x and 4.x print a warning for the SHA-1
# and 1024-bit cases, which is the whole point of those two files.
set -eu

cd "$(dirname "$0")"
out="certs"
keys="$(mktemp -d)"
trap 'rm -rf "$keys"' EXIT
mkdir -p "$out"

gen() {  # gen FILE "SUBJECT" DAYS GENPKEY-ARGS... -- X509-ARGS...
  local file="$1" subj="$2" days="$3"; shift 3
  local pkey=() ; while [ "$1" != "--" ]; do pkey+=("$1"); shift; done; shift
  openssl genpkey "${pkey[@]}" -out "$keys/k.pem" 2>/dev/null
  openssl req -x509 -key "$keys/k.pem" -out "$out/$file" -days "$days" \
    -subj "$subj" "$@" 2>/dev/null
  echo "  $out/$file"
}

echo "Writing certificates to $out/ ..."

# The healthy majority. These are what "keep" looks like.
gen portal.pem    "/C=PT/O=Example Lda/OU=Platform/CN=portal.example.internal" \
    825  -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -- -sha256
gen api.pem       "/C=PT/O=Example Lda/OU=Platform/CN=api.example.internal" \
    825  -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -- -sha256
gen marketing.pem "/C=PT/O=Example Lda/OU=Web/CN=www.example.com" \
    397  -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -- -sha384

# The one the exercise is looking for: a 1024-bit key AND a SHA-1 signature.
# Two reasons to retire it, in one file.
gen legacy.pem    "/C=PT/O=Example Lda/OU=Legacy/CN=legacy.example.internal" \
    400  -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -- -sha1

# Good algorithms, but already expired. Reading the dates is the point.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$keys/k.pem" 2>/dev/null
faketime_note="(dates set in the past by -not_before / -not_after)"
openssl req -x509 -key "$keys/k.pem" -out "$out/expired.pem" \
  -subj "/C=PT/O=Example Lda/OU=Platform/CN=old-api.example.internal" \
  -not_before 20220101000000Z -not_after 20230101000000Z -sha256 2>/dev/null
echo "  $out/expired.pem  $faketime_note"

echo "Done. Five certificates, no private keys kept."
