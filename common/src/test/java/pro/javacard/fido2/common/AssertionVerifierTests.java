// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import org.bouncycastle.util.encoders.Hex;
import org.testng.Assert;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.io.InputStream;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Properties;

// Assertions captured from a YubiKey with FIDO_2_3 firmware, one per algorithm
public class AssertionVerifierTests {

    @DataProvider
    public Object[][] algorithms() {
        return Arrays.stream(COSE.Algorithm.values()).map(a -> new Object[]{a}).toArray(Object[][]::new);
    }

    static Properties vector(COSE.Algorithm alg) throws Exception {
        Properties p = new Properties();
        try (InputStream in = AssertionVerifierTests.class.getResourceAsStream("vectors/" + alg.tag + ".properties")) {
            p.load(in);
        }
        return p;
    }

    @Test(dataProvider = "algorithms")
    public void testPublicKey(COSE.Algorithm alg) throws Exception {
        byte[] pub = Hex.decode(vector(alg).getProperty("pub"));
        Assert.assertEquals(pub.length, alg.publen);
        PublicKey key = COSEPublicKey.bytes2pubkey(pub);
        Assert.assertEquals(COSE.Algorithm.of(key), alg);
        Assert.assertEquals(COSEPublicKey.pubkey2bytes(key), pub);
    }

    @Test(dataProvider = "algorithms")
    public void testAssertion(COSE.Algorithm alg) throws Exception {
        Properties v = vector(alg);
        PublicKey key = COSEPublicKey.bytes2pubkey(Hex.decode(v.getProperty("pub")));
        AuthenticatorData authData = AuthenticatorData.fromBytes(Hex.decode(v.getProperty("authData")));
        byte[] clientDataHash = Hex.decode(v.getProperty("clientDataHash"));
        byte[] signature = Hex.decode(v.getProperty("signature"));
        Assert.assertTrue(AssertionVerifier.verify(authData, clientDataHash, signature, key));

        // Different challenge must not verify
        clientDataHash[0] ^= 1;
        Assert.assertFalse(AssertionVerifier.verify(authData, clientDataHash, signature, key));
    }
}
