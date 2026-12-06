// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import tools.jackson.databind.JsonNode;
import tools.jackson.dataformat.cbor.CBORGenerator;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveGenParameterSpec;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECNamedCurveSpec;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;

public class P256 {

    static ECParameterSpec secp256r1;

    static ECNamedCurveParameterSpec SPEC = ECNamedCurveTable.getParameterSpec("secp256r1");


    static {
        Security.addProvider(new BouncyCastleProvider());
        X9ECParameters curve = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName("secp256r1");
        secp256r1 = new ECNamedCurveSpec("secp256r1", curve.getCurve(), curve.getG(), curve.getN(), curve.getH());
    }

    byte[] private2public(byte[] key) {
        ECNamedCurveParameterSpec crv = ECNamedCurveTable.getParameterSpec("secp256r1");
        return crv.getG().multiply(new BigInteger(1, key)).getEncoded(false);
    }

    public static KeyPair ephemeral() {
        try {
            KeyPairGenerator keyGenerator = KeyPairGenerator.getInstance("EC");
            keyGenerator.initialize(new ECGenParameterSpec("secp256r1"));
            return keyGenerator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }

    public static ECPublicKey xy2pub(byte[] x, byte[] y) {
        return CryptoUtils.xy2pub(COSE.Curve.P256, x, y);
    }

    public static ECPrivateKey private2privkey(byte[] p) {
        try {
            ECPrivateKeySpec ec = new ECPrivateKeySpec(new BigInteger(p), secp256r1);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            return (ECPrivateKey) keyFactory.generatePrivate(ec);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] pubkey2uncompressed(ECPublicKey pubkey) {
        return CryptoUtils.pubkey2uncompressed(pubkey);
    }

    public static ECPublicKey uncompressed2pubkey(byte[] pubkey) {
        return CryptoUtils.uncompressed2pubkey(COSE.Curve.P256, pubkey);
    }

    public static ECPublicKey node2pubkey(JsonNode node) throws IOException {
        // This here is hacky and depends on jackson (we ask for string keys)
        byte[] x = COSE.Label.x.of(node).binaryValue();
        byte[] y = COSE.Label.y.of(node).binaryValue();
        return xy2pub(x, y);
    }

    static void pubkey2cbor(ECPublicKey pub, CBORGenerator container, int type) {
        container.writeStartObject(null, 5);

        container.writePropertyId(COSE.Label.kty.v);
        container.writeNumber(COSE.KeyType.EC2.v);

        container.writePropertyId(COSE.Label.alg.v);
        container.writeNumber(type);

        container.writePropertyId(COSE.Label.crv.v);
        container.writeNumber(COSE.Curve.P256.v);

        container.writePropertyId(COSE.Label.x.v);
        container.writeBinary(CryptoUtils.leftpad(CryptoUtils.positive(pub.getW().getAffineX().toByteArray()), 32));

        container.writePropertyId(COSE.Label.y.v);
        container.writeBinary(CryptoUtils.leftpad(CryptoUtils.positive(pub.getW().getAffineY().toByteArray()), 32));

        container.writeEndObject();
    }

    public static byte[] pubkey2cbor(ECPublicKey pub) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (CBORGenerator container = (CBORGenerator) CTAP2ProtocolHelpers.cborMapper.createGenerator(bos)) {
            pubkey2cbor(pub, container, COSE.Algorithm.ES256.v);
        }
        return bos.toByteArray();
    }
}
