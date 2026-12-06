package pro.javacard.fido2.common.enums;

public enum HMACSecretParameter {
    keyAgreement(1),
    saltEnc(2),
    saltAuth(3),
    pinUvAuthProtocol(4); // 2.1

    public final byte v;

    HMACSecretParameter(int v) {
        this.v = (byte) v;
    }
}
