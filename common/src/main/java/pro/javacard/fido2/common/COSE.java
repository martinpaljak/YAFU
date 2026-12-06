package pro.javacard.fido2.common;

import tools.jackson.databind.JsonNode;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPublicKey;
import java.util.Arrays;
import java.util.Optional;

// Names for COSE numerics (RFC 9052, RFC 9053)
public final class COSE {
    private COSE() {
    }

    // Key object labels
    public enum Label {
        kty(1),
        alg(3),
        crv(-1), // EC2 and OKP
        x(-2), // EC2 and OKP
        y(-3); // EC2

        public final int v;

        Label(int v) {
            this.v = v;
        }

        // Jackson gives string keys for CBOR integer keys
        public JsonNode of(JsonNode key) {
            return key.get(Integer.toString(v));
        }
    }

    public enum KeyType {
        OKP(1),
        EC2(2);

        public final int v;

        KeyType(int v) {
            this.v = v;
        }
    }

    public enum Curve {
        P256(1, "P-256", "secp256r1", 32),
        P384(2, "P-384", "secp384r1", 48),
        Ed25519(6, "Ed25519", "Ed25519", 32);

        public final int v;
        public final String title;
        // JCA curve name
        public final String jca;
        // Coordinate length in bytes
        public final int len;

        Curve(int v, String title, String jca, int len) {
            this.v = v;
            this.title = title;
            this.jca = jca;
            this.len = len;
        }
    }

    // Signature algorithms usable for credentials
    public enum Algorithm {
        ES256(-7, KeyType.EC2, Curve.P256, "p256", "SHA256withECDSA", 1 + 2 * Curve.P256.len),
        EdDSA(-8, KeyType.OKP, Curve.Ed25519, "ed25519", "Ed25519", Curve.Ed25519.len),
        ES384(-35, KeyType.EC2, Curve.P384, "p384", "SHA384withECDSA", 1 + 2 * Curve.P384.len);

        public final int v;
        public final KeyType kty;
        public final Curve crv;
        // Short name, as used in tool options and output
        public final String tag;
        // JCA signature name
        public final String jca;
        // Length of the raw public key
        public final int publen;

        Algorithm(int v, KeyType kty, Curve crv, String tag, String jca, int publen) {
            this.v = v;
            this.kty = kty;
            this.crv = crv;
            this.tag = tag;
            this.jca = jca;
            this.publen = publen;
        }

        public static Optional<Algorithm> valueOf(int v) {
            return Arrays.stream(values()).filter(e -> e.v == v).findFirst();
        }

        public static Optional<Algorithm> ofLength(int publen) {
            return Arrays.stream(values()).filter(e -> e.publen == publen).findFirst();
        }

        public static Algorithm of(PublicKey key) {
            if (key instanceof EdECPublicKey) {
                return EdDSA;
            } else if (key instanceof ECPublicKey ec) {
                int len = (ec.getParams().getCurve().getField().getFieldSize() + 7) / 8;
                return Arrays.stream(values()).filter(e -> e.kty == KeyType.EC2 && e.crv.len == len).findFirst()
                        .orElseThrow(() -> new IllegalArgumentException("Unknown curve: " + ec.getParams()));
            }
            throw new IllegalArgumentException("Unknown pubkey type: " + key);
        }

        public Signature verifier() throws GeneralSecurityException {
            return Signature.getInstance(jca);
        }
    }
}
