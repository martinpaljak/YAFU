package pro.javacard.fido2.common;

import tools.jackson.core.JsonParser;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;
import org.bouncycastle.util.encoders.Hex;

import java.io.IOException;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPublicKey;
import java.util.Arrays;

// COSE pubkey handling
public class COSEPublicKey {
    public static final int ECDH_ES_HKDF_256 = -25;

    static COSEPublicKey fromBytes(byte[] cbor) throws IOException {
        JsonParser parser = CTAP2ProtocolHelpers.cborMapper.createParser(cbor);
        ObjectNode parsed = parser.readValueAsTree();
        byte[] encoded = Arrays.copyOf(cbor, (int) parser.currentLocation().getByteOffset() - 1);
        return new COSEPublicKey(encoded, node2pubkey(parsed));
    }

    static COSEPublicKey fromParsedNode(JsonNode parsed) throws IOException {
        return new COSEPublicKey(null, node2pubkey(parsed));
    }

    // This here is hacky and depends on jackson (we ask for string keys)
    static PublicKey node2pubkey(JsonNode parsed) throws IOException {
        int id = COSE.Label.alg.of(parsed).asInt();
        COSE.Algorithm alg = COSE.Algorithm.valueOf(id).orElseThrow(() -> new IOException("Unknown key type: " + id));
        return switch (alg) {
            case ES256, ES384 ->
                    CryptoUtils.xy2pub(alg.crv, COSE.Label.x.of(parsed).binaryValue(), COSE.Label.y.of(parsed).binaryValue());
            case EdDSA -> Ed25519.bytes2pubkey(COSE.Label.x.of(parsed).binaryValue());
        };
    }

    private COSEPublicKey(byte[] encoded, PublicKey pubkey) {
        this.encoded = encoded;
        this.publicKey = pubkey;
    }

    byte[] encoded;

    PublicKey publicKey;

    public static byte[] pubkey2bytes(PublicKey pubkey) {
        return switch (COSE.Algorithm.of(pubkey)) {
            case ES256, ES384 -> CryptoUtils.pubkey2uncompressed((ECPublicKey) pubkey);
            case EdDSA -> Ed25519.pubkey2bytes((EdECPublicKey) pubkey);
        };
    }

    // Reverse of pubkey2bytes
    public static PublicKey bytes2pubkey(byte[] bytes) {
        COSE.Algorithm alg = COSE.Algorithm.ofLength(bytes.length).orElseThrow(() -> new IllegalArgumentException("Unknown key: " + Hex.toHexString(bytes)));
        return switch (alg) {
            case ES256, ES384 -> CryptoUtils.uncompressed2pubkey(alg.crv, bytes);
            case EdDSA -> Ed25519.bytes2pubkey(bytes);
        };
    }

    public byte[] getEncoded() {
        return encoded == null ? new byte[0] : encoded.clone();
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    @Override
    public String toString() {
        return COSE.Algorithm.of(publicKey).tag + ":" + Hex.toHexString(pubkey2bytes(publicKey));
    }
}
