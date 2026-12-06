// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;

import static pro.javacard.fido2.common.CryptoUtils.concatenate;

// PIN protocol implementation helpers
public final class PINProtocols {
    // PIN/UV auth protocol one
    public static final int V1 = 1;
    // PIN/UV auth protocol two
    public static final int V2 = 2;
    // AES block size, also the IV length
    public static final int AES_BLOCK = 16;
    // pinUvAuthParam message of authenticatorConfig and largeBlobs starts with 32 bytes of 0xFF
    static final int AUTH_PREFIX_LENGTH = 32;
    static final byte AUTH_PREFIX_BYTE = (byte) 0xFF;

    // 32 x 0xFF || command || rest
    public static byte[] auth_message(CTAP2Command command, byte[] rest) {
        var prefix = new byte[AUTH_PREFIX_LENGTH];
        Arrays.fill(prefix, AUTH_PREFIX_BYTE);
        return concatenate(prefix, new byte[]{command.cmd}, rest);
    }

    public static byte[] pad00(byte[] text, int blocksize) {
        int total = (text.length / blocksize + 1) * blocksize;
        return Arrays.copyOfRange(text, 0, total);
    }

    public static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] left16(byte[] v) {
        return Arrays.copyOf(v, 16);
    }

    public static byte[] hmac_sha256(byte[] k, byte[] v) {
        try {
            Mac hmacsha256 = Mac.getInstance("HmacSHA256");
            hmacsha256.init(new SecretKeySpec(k, "HmacSHA256"));
            return hmacsha256.doFinal(v);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] aes256_decrypt(byte[] key, byte[] payload) {
        return aes256_decrypt(key, new byte[AES_BLOCK], payload);
    }

    public static byte[] aes256_encrypt(byte[] key, byte[] payload) {
        return aes256_encrypt(key, new byte[AES_BLOCK], payload);
    }

    public static byte[] aes256_decrypt(byte[] key, byte[] iv, byte[] payload) {
        return aes256(Cipher.DECRYPT_MODE, key, iv, payload);
    }

    public static byte[] aes256_encrypt(byte[] key, byte[] iv, byte[] payload) {
        return aes256(Cipher.ENCRYPT_MODE, key, iv, payload);
    }

    static byte[] aes256(int mode, byte[] key, byte[] iv, byte[] payload) {
        try {
            Cipher aes256 = Cipher.getInstance("AES/CBC/NoPadding");
            aes256.init(mode, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return aes256.doFinal(payload);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }

    // ECDH x coordinate of the shared point
    public static byte[] ecdh(ECPublicKey cardKey, KeyPair hostEphemeral) {
        try {
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(hostEphemeral.getPrivate());
            ka.doPhase(cardKey, true);
            return ka.generateSecret();
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] shared_secret(ECPublicKey cardKey, KeyPair hostEphemeral) {
        // Derive secret SHA-256((baG).x)
        return sha256(ecdh(cardKey, hostEphemeral));
    }
}
