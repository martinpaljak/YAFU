// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Provider;

// ML-DSA (FIPS 204) public keys, via BouncyCastle
public class MLDSA {
    static final Provider BC = new BouncyCastleProvider();

    static MLDSAPublicKey bytes2pubkey(COSE.Algorithm alg, byte[] bytes) {
        try {
            KeyFactory kf = KeyFactory.getInstance("ML-DSA", BC);
            return (MLDSAPublicKey) kf.generatePublic(new MLDSAPublicKeySpec(MLDSAParameterSpec.fromName(alg.jca), bytes));
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("Can not handle " + alg.jca, e);
        }
    }

    public static byte[] pubkey2bytes(MLDSAPublicKey pubkey) {
        return pubkey.getPublicData();
    }
}
