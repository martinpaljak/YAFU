#!/bin/sh
# SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
# SPDX-License-Identifier: AGPL-3.0-or-later

# Checks the SSH signatures of yafu with other implementations.
#
# Needs a real security key: yafu has no software authenticator.
# Per algorithm, yafu registers a credential and makes a plain and a WebAuthn signature.
# That is 3 touches per algorithm, and the PIN on register if the key has one.
# Only the algorithms of the key are covered.
#
# Usage: parity.sh [algorithm ...]
# The algorithms are yafu options without the dashes: p256 ed25519 p384 mldsa44 mldsa65 mldsa87.
# The default is p256 ed25519.
#
# yafu ($YAFU, or on the PATH) signs. $YAFU can be the jar.
# FIDO_USB_DEVICE or FIDO_NFC_DEVICE choose the key, as with yafu.
# ssh-keygen ($SSH_KEYGEN, or on the PATH) checks the types that the ssh next to it lists.
# yausa ($YAUSA, or on the PATH) checks all types.
# One of the two may be absent.
set -eu
unset SSH_AUTH_SOCK

NAMESPACE=file
ORIGIN=https://example.com
[ $# -gt 0 ] || set -- p256 ed25519

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

YAFU=${YAFU:-$(command -v yafu || true)}
[ -n "$YAFU" ] || fail "yafu not found, set YAFU"
yafu() {
    case "$YAFU" in
        *.jar) java -jar "$YAFU" "$@" ;;
        *) "$YAFU" "$@" ;;
    esac
}

KEYGEN=${SSH_KEYGEN:-$(command -v ssh-keygen || true)}
YAUSA=${YAUSA:-$(command -v yausa || true)}
if [ -z "$KEYGEN" ] && [ -z "$YAUSA" ]; then
    fail "neither ssh-keygen nor yausa found"
fi

# The signature types of this OpenSSH. The other types are ours.
STOCK=""
if [ -n "$KEYGEN" ]; then
    STOCK=$("$(dirname "$KEYGEN")/ssh" -Q sig)
fi
stock() {
    echo "$STOCK" | grep -qxF "$1"
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

# Fails early when no key is attached
yafu -i >/dev/null 2>&1 || fail "no security key found by yafu -i"

checked=0

# Checks the signature $1.sig of the file $1 by key.pub, of type $2
verify() {
    if stock "$2"; then
        "$KEYGEN" -Y verify -f allowed_signers -I tester -n "$NAMESPACE" -s "$1.sig" <"$1" >/dev/null 2>&1 || fail "ssh-keygen rejects $2"
        if "$KEYGEN" -Y verify -f allowed_signers -I tester -n other -s "$1.sig" <"$1" >/dev/null 2>&1; then
            fail "ssh-keygen accepts $2 in another namespace"
        fi
        echo "ssh-keygen -Y verify: $2"
        checked=$((checked + 1))
    fi
    if [ -n "$YAUSA" ]; then
        "$YAUSA" verify -k key.pub "$1" >/dev/null 2>&1 || fail "yausa rejects $2"
        echo "Hello, World?" >tampered
        cp "$1.sig" tampered.sig
        if "$YAUSA" verify -k key.pub tampered >/dev/null 2>&1; then fail "yausa accepts a changed message with $2"; fi
        echo "yausa verify:         $2"
        checked=$((checked + 1))
    fi
}

for alg in "$@"; do
    mkdir "$alg"
    cd "$alg"
    echo "Register $alg, touch the key"
    yafu -r "tester@ssh:" "--$alg" --ssh-key key >/dev/null || fail "yafu can not register $alg"
    read -r keytype _ <key.pub
    echo "tester $(cat key.pub)" >allowed_signers
    echo "Hello, World!" >message
    cp message webauthn

    echo "Sign with $keytype, touch the key"
    yafu --ssh-key key --ssh-sign message --ssh-namespace "$NAMESPACE" >/dev/null || fail "yafu can not sign with $keytype"
    echo "Sign with $keytype as WebAuthn, touch the key"
    yafu --ssh-key key --ssh-sign webauthn --ssh-namespace "$NAMESPACE" --ssh-webauthn "$ORIGIN" >/dev/null || fail "yafu can not sign with $keytype as WebAuthn"

    if stock "$keytype"; then
        [ "$("$KEYGEN" -y -f key)" = "$(cat key.pub)" ] || fail "ssh-keygen reads another key from the key file of $keytype"
        echo "ssh-keygen -y:        $keytype"
        checked=$((checked + 1))
    fi
    verify message "$keytype"
    verify webauthn "webauthn-$keytype"
    cd ..
done
[ "$checked" -gt 0 ] || fail "nothing was checked"
echo "OK: $checked checks"
