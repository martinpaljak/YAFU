// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.HMACSecretParameter;
import tools.jackson.dataformat.cbor.CBORGenerator;

import java.io.IOException;
import java.security.interfaces.ECPublicKey;

public abstract class CTAP2Extension {

    abstract void serializeGetAssertionCBOR(CBORGenerator generator) throws IOException;

    abstract void serializeMakeCredentialCBOR(CBORGenerator generator) throws IOException;

    abstract String getExtensionName();

    public static class HMACSecret extends CTAP2Extension {
        private final ECPublicKey hostPublic;
        private final byte[] saltEnc;
        private final byte[] saltAuth;

        public HMACSecret() {
            hostPublic = null;
            saltAuth = null;
            saltEnc = null;
        }

        public HMACSecret(ECPublicKey hostPublic, byte[] saltEnc, byte[] saltAuth) {
            this.hostPublic = hostPublic;
            this.saltEnc = saltEnc.clone();
            this.saltAuth = saltAuth.clone();
        }

        @Override
        void serializeGetAssertionCBOR(CBORGenerator generator) throws IOException {
            generator.writeName(getExtensionName());
            generator.writeStartObject(null, 3);
            generator.writePropertyId(HMACSecretParameter.keyAgreement.v);
            P256.pubkey2cbor(hostPublic, generator, COSEPublicKey.ECDH_ES_HKDF_256);
            generator.writePropertyId(HMACSecretParameter.saltEnc.v);
            generator.writeBinary(saltEnc);
            generator.writePropertyId(HMACSecretParameter.saltAuth.v);
            generator.writeBinary(saltAuth);
            generator.writeEndObject();
        }

        @Override
        void serializeMakeCredentialCBOR(CBORGenerator generator) throws IOException {
            generator.writeName(getExtensionName());
            generator.writeBoolean(true);
        }

        @Override
        String getExtensionName() {
            return "hmac-secret";
        }
    }

    public static class CredProtect extends CTAP2Extension {
        public enum Protection {OPTIONAL, UNLESSKNOWN, REQUIRED}

        private final byte protection;

        public CredProtect(byte protection) {
            this.protection = protection;
        }

        @Override
        void serializeGetAssertionCBOR(CBORGenerator generator) throws IOException {
            // Nothing
        }

        @Override
        void serializeMakeCredentialCBOR(CBORGenerator generator) throws IOException {
            generator.writeName(getExtensionName());
            generator.writeNumber(protection);
        }

        @Override
        String getExtensionName() {
            return "credProtect";
        }
    }
}
