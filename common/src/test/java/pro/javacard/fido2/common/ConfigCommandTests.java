// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.ConfigSubCommand;
import pro.javacard.fido2.common.enums.GetInfoResponseParameter;
import org.bouncycastle.util.encoders.Hex;
import org.testng.annotations.Test;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

import java.util.Arrays;
import java.util.List;

import static org.testng.Assert.*;
import static pro.javacard.fido2.common.CryptoUtils.concatenate;
import static pro.javacard.fido2.common.enums.CTAP2Command.authenticatorConfig;
import static pro.javacard.fido2.common.enums.ConfigSubCommand.*;
import static pro.javacard.fido2.common.enums.SetMinPINLengthParameter.forceChangePin;
import static pro.javacard.fido2.common.enums.SetMinPINLengthParameter.minPinLengthRPIDs;
import static pro.javacard.fido2.common.enums.SetMinPINLengthParameter.newMinPINLength;

public class ConfigCommandTests {
    static final byte[] TOKEN = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    static final byte[] NO_PARAMS = new byte[0];

    // CTAP 2.1 section 6.11: the pinUvAuthParam message starts with 32 bytes of 0xFF
    static final byte[] MESSAGE_PREFIX = new byte[32];

    static {
        Arrays.fill(MESSAGE_PREFIX, (byte) 0xFF);
    }

    // authenticate(pinUvAuthToken, 32 x 0xFF || 0x0D || subCommand || subCommandParams), as diagnostic notation
    static String pinUvAuthParam(PinUvAuth protocol, ConfigSubCommand sub, byte[] params) {
        var message = concatenate(MESSAGE_PREFIX, new byte[]{authenticatorConfig.cmd, sub.v}, params);
        return "h'" + Hex.toHexString(protocol.authenticate(TOKEN, message)) + "'";
    }

    // The command byte must be authenticatorConfig; returns the CBOR body in diagnostic notation
    static String diag(byte[] command) {
        assertEquals(command[0], authenticatorConfig.cmd);
        return CBORDiag.diag(Arrays.copyOfRange(command, 1, command.length), CTAP2ProtocolHelpers.requestNames(authenticatorConfig));
    }

    static ConfigCommand authenticated(ConfigCommand cmd, PinUvAuth protocol) {
        return cmd.withPinProtocol(protocol.number()).withPinToken(TOKEN);
    }

    static String withoutParams(ConfigSubCommand sub, PinUvAuth protocol) {
        return """
                {
                  / subCommand / 1: %d,
                  / pinUvAuthProtocol / 3: %d,
                  / pinUvAuthParam / 4: %s
                }""".formatted(sub.v, protocol.number(), pinUvAuthParam(protocol, sub, NO_PARAMS));
    }

    @Test
    public void testNoParams() {
        for (var protocol : PinUvAuth.values()) {
            assertEquals(diag(authenticated(ConfigCommand.enableEnterpriseAttestation(), protocol).build()), withoutParams(enableEnterpriseAttestation, protocol));
            assertEquals(diag(authenticated(ConfigCommand.toggleAlwaysUv(), protocol).build()), withoutParams(toggleAlwaysUv, protocol));
        }
    }

    @Test
    public void testMinPINLength() {
        for (var protocol : PinUvAuth.values()) {
            var cmd = authenticated(ConfigCommand.setMinPINLength().withNewMinPINLength(6), protocol);
            assertEquals(CBORDiag.diag(cmd.params()), """
                    {
                      %d: 6
                    }""".formatted(newMinPINLength.v));
            assertEquals(diag(cmd.build()), """
                    {
                      / subCommand / 1: %d,
                      / subCommandParams / 2: {
                        %d: 6
                      },
                      / pinUvAuthProtocol / 3: %d,
                      / pinUvAuthParam / 4: %s
                    }""".formatted(setMinPINLength.v, newMinPINLength.v, protocol.number(), pinUvAuthParam(protocol, setMinPINLength, cmd.params())));
        }
    }

    @Test
    public void testMinPINLengthAll() {
        for (var protocol : PinUvAuth.values()) {
            var cmd = authenticated(ConfigCommand.setMinPINLength().withNewMinPINLength(8).withMinPinLengthRPIDs(List.of("example.com")).withForceChangePin(true), protocol);
            assertEquals(diag(cmd.build()), """
                    {
                      / subCommand / 1: %d,
                      / subCommandParams / 2: {
                        %d: 8,
                        %d: ["example.com"],
                        %d: true
                      },
                      / pinUvAuthProtocol / 3: %d,
                      / pinUvAuthParam / 4: %s
                    }""".formatted(setMinPINLength.v, newMinPINLength.v, minPinLengthRPIDs.v, forceChangePin.v,
                    protocol.number(), pinUvAuthParam(protocol, setMinPINLength, cmd.params())));
        }
    }

    @Test
    public void testKnownAnswer() {
        // 0x0D {
        //   1: 3,
        //   2: {1: 8, 2: ["example.com"], 3: true},
        //   3: 2,
        //   4: h'daa4...ff9e' (HMAC-SHA-256 of the message under TOKEN)
        // }
        var expected = Hex.decode("0d" + "a4" + "0103" + "02a3010802816b6578616d706c652e636f6d03f5" + "0302"
                + "045820daa4c68b1d661a37604f051d23b86e814c712b6e3b7d0c74234345bcf6a7ff9e");
        var cmd = ConfigCommand.setMinPINLength().withNewMinPINLength(8).withMinPinLengthRPIDs(List.of("example.com")).withForceChangePin(true);
        assertEquals(authenticated(cmd, PinUvAuth.TWO).build(), expected);
    }

    @Test
    public void testNoToken() {
        assertEquals(diag(ConfigCommand.toggleAlwaysUv().build()), """
                {
                  / subCommand / 1: %d
                }""".formatted(toggleAlwaysUv.v));
    }

    static boolean supported(ObjectNode info, ConfigSubCommand sub) {
        return ConfigCommand.supported(AuthenticatorInfo.of(info), sub);
    }

    static ObjectNode info(boolean cfg, ConfigSubCommand[] listed, String... options) {
        var info = JsonNodeFactory.instance.objectNode();
        var opts = info.putObject(GetInfoResponseParameter.options.name());
        opts.put(ConfigCommand.CONFIG_OPTION, cfg);
        for (var o : options)
            opts.put(o, false);
        if (listed != null) {
            var a = info.putArray(GetInfoResponseParameter.authenticatorConfigCommands.name());
            for (var l : listed)
                a.add(Byte.toUnsignedInt(l.v));
        }
        return info;
    }

    @Test
    public void testSupportedListed() {
        var info = info(true, new ConfigSubCommand[]{enableEnterpriseAttestation, setMinPINLength});
        assertTrue(supported(info, enableEnterpriseAttestation));
        assertFalse(supported(info, toggleAlwaysUv));
        assertTrue(supported(info, setMinPINLength));
        assertFalse(supported(info, vendorPrototype));
        // The list wins over the options
        assertFalse(supported(info(true, new ConfigSubCommand[]{}, ConfigCommand.ALWAYS_UV_OPTION), toggleAlwaysUv));
    }

    @Test
    public void testSupportedFallback() {
        assertFalse(supported(info(true, null), enableEnterpriseAttestation));
        assertFalse(supported(info(true, null), toggleAlwaysUv));
        assertFalse(supported(info(true, null), setMinPINLength));
        // ep and alwaysUv count when present, even false
        var info = info(true, null, ConfigCommand.EP_OPTION, ConfigCommand.ALWAYS_UV_OPTION);
        assertTrue(supported(info, enableEnterpriseAttestation));
        assertTrue(supported(info, toggleAlwaysUv));
        // setMinPINLength must be true
        assertFalse(supported(info(true, null, ConfigCommand.MIN_PIN_OPTION), setMinPINLength));
        ((ObjectNode) info.get(GetInfoResponseParameter.options.name())).put(ConfigCommand.MIN_PIN_OPTION, true);
        assertTrue(supported(info, setMinPINLength));
    }

    @Test
    public void testSupportedNoConfig() {
        var info = info(false, new ConfigSubCommand[]{enableEnterpriseAttestation, toggleAlwaysUv, setMinPINLength}, ConfigCommand.EP_OPTION, ConfigCommand.ALWAYS_UV_OPTION);
        for (var sub : ConfigSubCommand.values())
            assertFalse(supported(info, sub));
        info.remove(GetInfoResponseParameter.options.name());
        assertFalse(supported(info, enableEnterpriseAttestation));
    }
}
