// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.ClientPINCommandParameter;
import pro.javacard.fido2.common.enums.ClientPINCommandSubCommand;
import tools.jackson.dataformat.cbor.CBORGenerator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.interfaces.ECPublicKey;

public class ClientPINCommand {
    byte protocol = -1;
    byte subCommand = -1;
    byte[] pinAuth;
    byte[] newPinEnc;
    byte[] pinHashEnc;
    ECPublicKey keyAgreementKey;
    int permissions = -1;
    String rpId;

    public ClientPINCommand withProtocol(int protocol) {
        this.protocol = (byte) (protocol & 0xFF);
        return this;
    }

    public ClientPINCommand withSubCommand(int subCommand) {
        this.subCommand = (byte) (subCommand & 0xFF);
        return this;
    }

    public ClientPINCommand withHostKey(ECPublicKey key) {
        this.keyAgreementKey = key;
        return this;
    }

    public ClientPINCommand withPinAuth(byte[] pinAuth) {
        this.pinAuth = pinAuth.clone();
        return this;
    }

    public ClientPINCommand withPinHashEnc(byte[] pinHashEnc) {
        this.pinHashEnc = pinHashEnc.clone();
        return this;
    }

    public ClientPINCommand withNewPinEnc(byte[] newPinEnc) {
        this.newPinEnc = newPinEnc.clone();
        return this;
    }

    public ClientPINCommand withPermissions(int permissions) {
        this.permissions = permissions;
        return this;
    }

    public ClientPINCommand withRpId(String rpId) {
        this.rpId = rpId;
        return this;
    }

    public static ClientPINCommand getRetriesV1() {
        return new ClientPINCommand().withProtocol(PINProtocols.V1).withSubCommand(ClientPINCommandSubCommand.getReries.value());
    }

    public static ClientPINCommand getKeyAgreementV1() {
        return new ClientPINCommand().withProtocol(PINProtocols.V1).withSubCommand(ClientPINCommandSubCommand.getKeyAgreement.value());
    }

    public static ClientPINCommand getKeyAgreement(PinUvAuth protocol) {
        return new ClientPINCommand().withProtocol(protocol.number()).withSubCommand(ClientPINCommandSubCommand.getKeyAgreement.value());
    }

    public byte[] build() {
        if (protocol == -1 || subCommand == -1)
            throw new IllegalArgumentException("protocol and subcommand not set!");

        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        try (CBORGenerator cborGenerator = (CBORGenerator) CTAP2ProtocolHelpers.cborMapper.createGenerator(byteArrayOutputStream)) {
            int numItems = 2;
            if (keyAgreementKey != null)
                numItems++;
            if (pinAuth != null)
                numItems++;
            if (newPinEnc != null)
                numItems++;
            if (pinHashEnc != null)
                numItems++;
            if (permissions != -1)
                numItems++;
            if (rpId != null)
                numItems++;

            cborGenerator.writeStartObject(null, numItems);
            cborGenerator.writePropertyId(ClientPINCommandParameter.pinProtocol.value());
            cborGenerator.writeNumber(protocol);
            cborGenerator.writePropertyId(ClientPINCommandParameter.subCommand.value());
            cborGenerator.writeNumber(subCommand);
            if (keyAgreementKey != null) {
                cborGenerator.writePropertyId(ClientPINCommandParameter.keyAgreement.value());
                P256.pubkey2cbor(keyAgreementKey, cborGenerator, COSEPublicKey.ECDH_ES_HKDF_256);
            }
            if (pinAuth != null) {
                cborGenerator.writePropertyId(ClientPINCommandParameter.pinAuth.value());
                cborGenerator.writeBinary(pinAuth);
            }
            if (newPinEnc != null) {
                cborGenerator.writePropertyId(ClientPINCommandParameter.newPinEnc.value());
                cborGenerator.writeBinary(newPinEnc);
            }
            if (pinHashEnc != null) {
                cborGenerator.writePropertyId(ClientPINCommandParameter.pinHashEnc.value());
                cborGenerator.writeBinary(pinHashEnc);
            }
            if (permissions != -1) {
                cborGenerator.writePropertyId(ClientPINCommandParameter.permissions.value());
                cborGenerator.writeNumber(permissions);
            }
            if (rpId != null) {
                cborGenerator.writePropertyId(ClientPINCommandParameter.rpId.value());
                cborGenerator.writeString(rpId);
            }
        }
        return CTAP2ProtocolHelpers.ctap2command(CTAP2Command.authenticatorClientPIN, byteArrayOutputStream.toByteArray());
    }
}
