// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.CredentialManagementPreCommandParameter;
import pro.javacard.fido2.common.enums.CredentialManagementSubCommand;
import pro.javacard.fido2.common.enums.CredentialManagementSubCommandParameter;
import tools.jackson.dataformat.cbor.CBORGenerator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;


// FIDO_2_1_PRE stuff from https://fidoalliance.org/specs/fido2/vendor/CredentialManagementPrototype.pdf
public class CredentialManagementCommand {
    // Subcommands:

    // getCredsMetadata
    // enumerateRPsBegin
    // enumerateRPsGetNextRP
    // enumerateCredentialsBegin
    // enumerateCredentialsGetNextCredential
    // deleteCredential


    // getInfo options for the final and the preview command
    public static final String MGMT_OPTION = "credMgmt";
    public static final String PREVIEW_OPTION = "credentialMgmtPreview";

    CTAP2Command command = CTAP2Command.authenticatorCredentialManagementPre;
    byte subCommand = -1;
    byte[] pinAuth;
    byte pinProtocol = -1;
    byte[] rpidHash;
    byte[] credentialId;
    byte[] pinToken;

    public CredentialManagementCommand withCommand(CTAP2Command command) {
        this.command = command;
        return this;
    }

    // Final command if the device has it, preview otherwise
    public static CTAP2Command command(AuthenticatorInfo info) {
        if (info.option(MGMT_OPTION).orElse(false))
            return CTAP2Command.authenticatorCredentialManagement;
        if (info.option(PREVIEW_OPTION).orElse(false) || info.has(CTAPVersion.FIDO_2_1_PRE))
            return CTAP2Command.authenticatorCredentialManagementPre;
        throw new CTAPProtocolError("No credential management: no %s or %s option and no %s version".formatted(MGMT_OPTION, PREVIEW_OPTION, CTAPVersion.FIDO_2_1_PRE.name()));
    }

    public CredentialManagementCommand withSubCommand(int command) {
        subCommand = (byte) (command & 0X7F);
        return this;
    }

    public CredentialManagementCommand withPinProtocol(int protocol) {
        this.pinProtocol = (byte) (protocol & 0xFF);
        return this;
    }

    public CredentialManagementCommand withPinAuth(byte[] pinAuth) {
        this.pinAuth = pinAuth.clone();
        return this;
    }

    public CredentialManagementCommand withPinToken(byte[] pinToken) {
        this.pinToken = pinToken.clone();
        return this;
    }

    public CredentialManagementCommand withParamRpIdHash(byte[] hash) {
        this.rpidHash = hash.clone();
        return this;
    }

    public CredentialManagementCommand withParamCredentialId(byte[] id) {
        this.credentialId = id.clone();
        return this;
    }

    static CredentialManagementCommand of(CredentialManagementSubCommand sub) {
        return new CredentialManagementCommand().withSubCommand(sub.v);
    }

    public static CredentialManagementCommand getCredsMetadata() {
        return of(CredentialManagementSubCommand.getCredsMetadata).withPinProtocol(PINProtocols.V1);
    }

    public static CredentialManagementCommand getRPs() {
        return of(CredentialManagementSubCommand.enumerateRPsBegin).withPinProtocol(PINProtocols.V1);
    }

    public static CredentialManagementCommand getNextRP() {
        return of(CredentialManagementSubCommand.enumerateRPsGetNextRP);
    }

    public static CredentialManagementCommand getCredentials(byte[] rpIdHash) {
        return of(CredentialManagementSubCommand.enumerateCredentialsBegin)
                .withParamRpIdHash(rpIdHash)
                .withPinProtocol(PINProtocols.V1);
    }

    public static CredentialManagementCommand getNextCredential() {
        return of(CredentialManagementSubCommand.enumerateCredentialsGetNextCredential);
    }

    public static CredentialManagementCommand deleteCredential(byte[] credentialId) {
        return of(CredentialManagementSubCommand.deleteCredential)
                .withParamCredentialId(credentialId)
                .withPinProtocol(PINProtocols.V1);
    }

    public byte[] build() {
        if (subCommand == -1)
            throw new IllegalArgumentException("subcommand not set!");

        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        try (CBORGenerator cborGenerator = (CBORGenerator) CTAP2ProtocolHelpers.cborMapper.createGenerator(byteArrayOutputStream)) {
            int numItems = 1; // subcommand
            if (pinProtocol != -1 || pinToken != null)
                numItems++;
            if (pinAuth != null || pinToken != null)
                numItems++;
            if (rpidHash != null || credentialId != null)
                numItems++;

            cborGenerator.writeStartObject(null, numItems);

            cborGenerator.writePropertyId(CredentialManagementPreCommandParameter.subCommand.v);
            cborGenerator.writeNumber(subCommand);

            if (rpidHash != null || credentialId != null) {
                cborGenerator.writePropertyId(CredentialManagementPreCommandParameter.subCommandParams.v);
                cborGenerator.writeStartObject(null, 1);
                if (rpidHash != null) {
                    cborGenerator.writePropertyId(CredentialManagementSubCommandParameter.rpIDHash.v);
                    cborGenerator.writeBinary(rpidHash);
                } else if (credentialId != null) {
                    cborGenerator.writePropertyId(CredentialManagementSubCommandParameter.credentialID.v);
                    cborGenerator.writeStartObject(null, 2);
                    cborGenerator.writeName("type");
                    cborGenerator.writeString("public-key");
                    cborGenerator.writeName("id");
                    cborGenerator.writeBinary(credentialId);
                    cborGenerator.writeEndObject();
                }
                cborGenerator.writeEndObject();
            }
            if (pinProtocol != -1) {
                cborGenerator.writePropertyId(CredentialManagementPreCommandParameter.pinProtocol.v);
                cborGenerator.writeNumber(pinProtocol);
            }
            if (pinToken != null && pinAuth == null) {
                PinUvAuth protocol = PinUvAuth.of(pinProtocol).orElseThrow(() -> new IllegalArgumentException("Unsupported pinProtocol: " + pinProtocol));
                CredentialManagementSubCommand sub = CredentialManagementSubCommand.valueOf(subCommand)
                        .orElseThrow(() -> new IllegalArgumentException("Invalid subCommand for pinAuth: " + subCommand));
                pinAuth = switch (sub) {
                    case getCredsMetadata, enumerateRPsBegin -> protocol.authenticate(pinToken, new byte[]{sub.v});
                    case enumerateCredentialsBegin, deleteCredential ->
                            protocol.authenticate(pinToken, CryptoUtils.concatenate(new byte[]{sub.v}, getAuthParameter()));
                    default -> throw new IllegalArgumentException("Invalid subCommand for pinAuth: " + subCommand);
                };
            }
            if (pinAuth != null) {
                cborGenerator.writePropertyId(CredentialManagementPreCommandParameter.pinAuth.v);
                cborGenerator.writeBinary(pinAuth);
            }
        }
        return CTAP2ProtocolHelpers.ctap2command(command, byteArrayOutputStream.toByteArray());
    }

    public byte[] getAuthParameter() {
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        try (CBORGenerator cborGenerator = (CBORGenerator) CTAP2ProtocolHelpers.cborMapper.createGenerator(byteArrayOutputStream)) {
            cborGenerator.writeStartObject(null, 1);
            if (subCommand == CredentialManagementSubCommand.enumerateCredentialsBegin.v) {
                cborGenerator.writePropertyId(CredentialManagementSubCommandParameter.rpIDHash.v);
                cborGenerator.writeBinary(rpidHash);
            } else if (subCommand == CredentialManagementSubCommand.deleteCredential.v) {
                cborGenerator.writePropertyId(CredentialManagementSubCommandParameter.credentialID.v);
                cborGenerator.writeStartObject(null, 2);
                cborGenerator.writeName("type");
                cborGenerator.writeString("public-key");
                cborGenerator.writeName("id");
                cborGenerator.writeBinary(credentialId);
                cborGenerator.writeEndObject();
            } else {
                throw new IllegalStateException("auth parameter is only for enumerateCredentialsBegin and deleteCredential");
            }
            cborGenerator.writeEndObject();
        }
        return byteArrayOutputStream.toByteArray();
    }
}
