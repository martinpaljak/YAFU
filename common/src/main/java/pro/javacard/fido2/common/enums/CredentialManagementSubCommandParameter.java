package pro.javacard.fido2.common.enums;

public enum CredentialManagementSubCommandParameter {
    rpIDHash(1),
    credentialID(2),
    user(3); // 2.1

    public final byte v;

    CredentialManagementSubCommandParameter(int v) {
        this.v = (byte) v;
    }
}
