#!/usr/bin/env bash
# Writes update.txt for a release's zip: sign.sh <version> <zip> <private key, PEM>
# crates/app/src/update.rs reads it.
set -euo pipefail
version=$1 zip=$2 key=$3
printf 'farfromthetree %s\n%s %s\n' "$version" "$(stat -c %s "$zip")" "$(sha256sum < "$zip" | cut -d' ' -f1)" > update.txt
openssl pkeyutl -sign -rawin -inkey "$key" -in update.txt -out update.sig
# Refuses to publish what players would refuse.
{ printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; base64 -d "$(dirname "$0")/../crates/app/update.pub"; } > update.der
openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey update.der -in update.txt -sigfile update.sig
base64 -w0 update.sig >> update.txt
echo >> update.txt
rm update.sig update.der
