// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import tools.jackson.dataformat.cbor.CBORGenerator;

import pro.javacard.fido2.common.enums.ConfigCommandParameter;
import pro.javacard.fido2.common.enums.ConfigSubCommand;
import pro.javacard.fido2.common.enums.SetMinPINLengthParameter;

import java.io.ByteArrayOutputStream;
import java.util.List;

import static pro.javacard.fido2.common.CryptoUtils.concatenate;

// authenticatorConfig (CTAP 2.1 section 6.11)
public class ConfigCommand {
    // getInfo options
    public static final String CONFIG_OPTION = "authnrCfg";
    public static final String EP_OPTION = "ep";
    public static final String ALWAYS_UV_OPTION = "alwaysUv";
    public static final String MIN_PIN_OPTION = "setMinPINLength";

    final ConfigSubCommand sub;
    int pinProtocol = -1;
    byte[] pinToken;
    Integer newMinPINLength;
    List<String> minPinLengthRPIDs;
    Boolean forceChangePin;

    ConfigCommand(ConfigSubCommand sub) {
        this.sub = sub;
    }

    public ConfigSubCommand sub() {
        return sub;
    }

    public static ConfigCommand enableEnterpriseAttestation() {
        return new ConfigCommand(ConfigSubCommand.enableEnterpriseAttestation);
    }

    public static ConfigCommand toggleAlwaysUv() {
        return new ConfigCommand(ConfigSubCommand.toggleAlwaysUv);
    }

    public static ConfigCommand setMinPINLength() {
        return new ConfigCommand(ConfigSubCommand.setMinPINLength);
    }

    public ConfigCommand withNewMinPINLength(int length) {
        this.newMinPINLength = length;
        return this;
    }

    public ConfigCommand withMinPinLengthRPIDs(List<String> rpIds) {
        this.minPinLengthRPIDs = List.copyOf(rpIds);
        return this;
    }

    public ConfigCommand withForceChangePin(boolean force) {
        this.forceChangePin = force;
        return this;
    }

    public ConfigCommand withPinProtocol(int protocol) {
        this.pinProtocol = protocol;
        return this;
    }

    public ConfigCommand withPinToken(byte[] pinToken) {
        this.pinToken = pinToken.clone();
        return this;
    }

    // Whether the device supports the subcommand, from its getInfo
    public static boolean supported(AuthenticatorInfo info, ConfigSubCommand sub) {
        if (!info.option(CONFIG_OPTION).orElse(false))
            return false;
        if (info.authenticatorConfigCommands().isPresent())
            return info.authenticatorConfigCommands().get().contains(Byte.toUnsignedInt(sub.v));
        return switch (sub) {
            case enableEnterpriseAttestation -> info.option(EP_OPTION).isPresent();
            case toggleAlwaysUv -> info.option(ALWAYS_UV_OPTION).isPresent();
            case setMinPINLength -> info.option(MIN_PIN_OPTION).orElse(false);
            case vendorPrototype -> false;
        };
    }

    boolean hasParams() {
        return newMinPINLength != null || minPinLengthRPIDs != null || forceChangePin != null;
    }

    void writeParams(CBORGenerator gen) {
        var count = (newMinPINLength != null ? 1 : 0) + (minPinLengthRPIDs != null ? 1 : 0) + (forceChangePin != null ? 1 : 0);
        gen.writeStartObject(null, count);
        if (newMinPINLength != null) {
            gen.writePropertyId(SetMinPINLengthParameter.newMinPINLength.v);
            gen.writeNumber(newMinPINLength);
        }
        if (minPinLengthRPIDs != null) {
            gen.writePropertyId(SetMinPINLengthParameter.minPinLengthRPIDs.v);
            gen.writeStartArray(null, minPinLengthRPIDs.size());
            for (var rpId : minPinLengthRPIDs)
                gen.writeString(rpId);
            gen.writeEndArray();
        }
        if (forceChangePin != null) {
            gen.writePropertyId(SetMinPINLengthParameter.forceChangePin.v);
            gen.writeBoolean(forceChangePin);
        }
        gen.writeEndObject();
    }

    // CBOR of subCommandParams as sent, empty if none
    public byte[] params() {
        var out = new ByteArrayOutputStream();
        if (hasParams()) {
            try (var gen = (CBORGenerator) CTAP2ProtocolHelpers.cborMapper.createGenerator(out)) {
                writeParams(gen);
            }
        }
        return out.toByteArray();
    }

    // 32 x 0xFF || 0x0D || subCommand || subCommandParams
    public static byte[] authMessage(ConfigSubCommand sub, byte[] params) {
        return PINProtocols.auth_message(CTAP2Command.authenticatorConfig, concatenate(new byte[]{sub.v}, params));
    }

    public byte[] build() {
        byte[] pinAuth = null;
        if (pinToken != null) {
            var protocol = PinUvAuth.of(pinProtocol).orElseThrow(() -> new IllegalArgumentException("Unsupported pinUvAuthProtocol: " + pinProtocol));
            pinAuth = protocol.authenticate(pinToken, authMessage(sub, params()));
        }
        var out = new ByteArrayOutputStream();
        try (var gen = (CBORGenerator) CTAP2ProtocolHelpers.cborMapper.createGenerator(out)) {
            var count = 1 + (hasParams() ? 1 : 0) + (pinAuth != null ? 2 : 0);
            gen.writeStartObject(null, count);
            gen.writePropertyId(ConfigCommandParameter.subCommand.v);
            gen.writeNumber(Byte.toUnsignedInt(sub.v));
            if (hasParams()) {
                gen.writePropertyId(ConfigCommandParameter.subCommandParams.v);
                writeParams(gen);
            }
            if (pinAuth != null) {
                gen.writePropertyId(ConfigCommandParameter.pinUvAuthProtocol.v);
                gen.writeNumber(pinProtocol);
                gen.writePropertyId(ConfigCommandParameter.pinUvAuthParam.v);
                gen.writeBinary(pinAuth);
            }
            gen.writeEndObject();
        }
        return CTAP2ProtocolHelpers.ctap2command(CTAP2Command.authenticatorConfig, out.toByteArray());
    }
}
