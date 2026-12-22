#!/usr/bin/env bash
# make-pki.sh — a two-tier CA for Atalaia Hotels, and one server certificate.
#
#   ./make-pki.sh          creates ./pki/ (root, intermediate, pms leaf)
#   ./make-pki.sh --help   this text
#
# What you get in pki/:
#   root.pem            the trust anchor. The only file a client needs in advance
#   intermediate.pem    signed by the root; it signs the servers
#   pms.pem             the leaf, for pms.atalaia.example, 90 days
#   chain.pem           leaf + intermediate, in the order a server must send them
#
# The keys are in there too, because this is a lab. In the hotel the root key
# would be offline, and this script would not have been able to run at all.
set -euo pipefail
[[ "${1:-}" =~ ^(-h|--help|help)$ ]] && { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }
[[ -e pki ]] && { echo "pki/ already exists. Move it away first; overwriting a CA is a career event." >&2; exit 1; }
umask 077
mkdir pki && cd pki

ec() { openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$1" -out "$2" 2>/dev/null; }

ec P-384 root.key
openssl req -x509 -new -key root.key -sha384 -days 3650 -out root.pem \
  -subj "/O=Atalaia Hotels/CN=Atalaia Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" -addext "keyUsage=critical,keyCertSign,cRLSign"

ec P-384 intermediate.key
openssl req -new -key intermediate.key -subj "/O=Atalaia Hotels/CN=Atalaia Issuing CA" |
  openssl x509 -req -CA root.pem -CAkey root.key -CAcreateserial -sha384 -days 1095 -out intermediate.pem \
    -extfile <(printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n') 2>/dev/null

ec P-256 pms.key
openssl req -new -key pms.key -subj "/O=Atalaia Hotels/CN=pms.atalaia.example" |
  openssl x509 -req -CA intermediate.pem -CAkey intermediate.key -CAcreateserial -sha256 -days 90 -out pms.pem \
    -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:pms.atalaia.example\n') 2>/dev/null

cat pms.pem intermediate.pem > chain.pem
echo "Done. pki/ has a root, an intermediate and a server certificate."
echo "Now prove the chain, before a server does it for you:"
echo "  openssl verify -CAfile pki/root.pem -untrusted pki/intermediate.pem pki/pms.pem"
