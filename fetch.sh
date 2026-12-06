#!/bin/sh
# SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
# SPDX-License-Identifier: AGPL-3.0-or-later

# Downloads the third party files that are not kept in the repository.
# Needs curl.
set -eu
cd "$(dirname "$0")"

BLOB=common/src/main/resources/pro/javacard/fido2/common/mds/blob.jwt
ROOTS=tool/src/main/resources/pro/javacard/fido2/tool/roots/yubikey-u2f.pem
SPEC=docs/CredentialManagementPrototype.pdf

get() {
    mkdir -p "$(dirname "$2")"
    curl -fsSL --retry 3 -o "$2" "$1"
    echo "$2"
}

# FIDO Metadata Service blob. The service limits requests, so keep the copy.
[ -s "$BLOB" ] || get https://mds3.fidoalliance.org/ "$BLOB"

# CTAP 2.1 PRE credential management, for CredentialManagementCommand
get https://fidoalliance.org/specs/fido2/vendor/CredentialManagementPrototype.pdf "$SPEC"

# Yubico attestation roots: keep the certificates, drop the text around them
get https://developers.yubico.com/PKI/yubico-ca-certs.txt "$ROOTS.txt"
sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$ROOTS.txt" > "$ROOTS"
rm "$ROOTS.txt"
