// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static pro.javacard.fido2.common.CryptoUtils.concatenate;
import static pro.javacard.fido2.common.PINProtocols.*;

// PIN/UV auth protocols (CTAP 2.1 section 6.5)
public enum PinUvAuth {
    ONE(V1) {
        @Override
        public byte[] kdf(byte[] z) {
            return sha256(z);
        }

        @Override
        public byte[] encrypt(byte[] key, byte[] plaintext) {
            return aes256_encrypt(key, plaintext);
        }

        @Override
        public byte[] decrypt(byte[] key, byte[] ciphertext) {
            return aes256_decrypt(key, ciphertext);
        }

        @Override
        public byte[] authenticate(byte[] key, byte[] message) {
            return left16(hmac_sha256(key, message));
        }
    },
    TWO(V2) {
        @Override
        public byte[] kdf(byte[] z) {
            return concatenate(hkdf(z, HMAC_INFO), hkdf(z, AES_INFO));
        }

        @Override
        public byte[] encrypt(byte[] key, byte[] plaintext) {
            var iv = CryptoUtils.random(AES_BLOCK);
            return concatenate(iv, aes256_encrypt(aes_key(key), iv, plaintext));
        }

        @Override
        public byte[] decrypt(byte[] key, byte[] ciphertext) {
            var iv = Arrays.copyOf(ciphertext, AES_BLOCK);
            return aes256_decrypt(aes_key(key), iv, Arrays.copyOfRange(ciphertext, AES_BLOCK, ciphertext.length));
        }

        @Override
        public byte[] authenticate(byte[] key, byte[] message) {
            return hmac_sha256(hmac_key(key), message);
        }
    };

    // Protocol two key derivation parameters
    static final int KEY_LENGTH = 32;
    static final byte[] HKDF_SALT = new byte[KEY_LENGTH];
    static final byte[] HMAC_INFO = "CTAP2 HMAC key".getBytes(StandardCharsets.US_ASCII);
    static final byte[] AES_INFO = "CTAP2 AES key".getBytes(StandardCharsets.US_ASCII);

    // getInfo option for getPinUvAuthTokenUsingPinWithPermissions support
    public static final String TOKEN_OPTION = "pinUvAuthToken";

    private final int number;

    PinUvAuth(int number) {
        this.number = number;
    }

    public int number() {
        return number;
    }

    // Shared secret from the ECDH x coordinate
    public abstract byte[] kdf(byte[] z);

    public abstract byte[] encrypt(byte[] key, byte[] plaintext);

    public abstract byte[] decrypt(byte[] key, byte[] ciphertext);

    // pinUvAuthParam over message, keyed with a shared secret or a pinUvAuthToken
    public abstract byte[] authenticate(byte[] key, byte[] message);

    public byte[] shared_secret(ECPublicKey cardKey, KeyPair hostEphemeral) {
        return kdf(ecdh(cardKey, hostEphemeral));
    }

    public static Optional<PinUvAuth> of(int number) {
        return Arrays.stream(values()).filter(p -> p.number == number).findFirst();
    }

    // Protocol for getPinUvAuthTokenUsingPinWithPermissions, empty means legacy getPINToken
    public static Optional<PinUvAuth> preferred(boolean pinUvAuthToken, List<Integer> protocols) {
        if (!pinUvAuthToken)
            return Optional.empty();
        return protocols.stream().map(PinUvAuth::of).flatMap(Optional::stream).findFirst();
    }

    public static Optional<PinUvAuth> preferred(AuthenticatorInfo info) {
        return preferred(info.option(TOKEN_OPTION).orElse(false), info.pinUvAuthProtocols());
    }

    static byte[] hkdf(byte[] z, byte[] info) {
        var gen = new HKDFBytesGenerator(new SHA256Digest());
        gen.init(new HKDFParameters(z, HKDF_SALT, info));
        var out = new byte[KEY_LENGTH];
        gen.generateBytes(out, 0, out.length);
        return out;
    }

    // Protocol two: the 64 byte shared secret is HMAC key || AES key, a token is used as is
    static byte[] hmac_key(byte[] key) {
        return key.length == 2 * KEY_LENGTH ? Arrays.copyOf(key, KEY_LENGTH) : key;
    }

    static byte[] aes_key(byte[] key) {
        return key.length == 2 * KEY_LENGTH ? Arrays.copyOfRange(key, KEY_LENGTH, key.length) : key;
    }
}
