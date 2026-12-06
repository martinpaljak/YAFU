// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.CTAP2Error;
import pro.javacard.fido2.common.enums.MakeCredentialCommandParameter;
import org.testng.annotations.Test;
import tools.jackson.databind.node.ObjectNode;

import java.util.Arrays;
import java.util.List;
import java.util.OptionalInt;
import java.util.Set;
import java.util.function.Predicate;

import static org.testng.Assert.*;
import static pro.javacard.fido2.common.DeviceSelection.Outcome.*;

public class DeviceSelectionTests {
    static final List<String> READERS = List.of("Yubico YubiKey FIDO+CCID", "Yubico YubiKey FIDO+CCID 01", "ACS ACR122U");

    static List<Predicate<String>> tiers(String q) {
        return List.of(r -> r.equalsIgnoreCase(q), r -> r.toLowerCase().contains(q.toLowerCase()));
    }

    static List<String> resolve(String q) {
        return DeviceSelection.resolve(READERS, q, tiers(q));
    }

    @Test
    public void testIndex() {
        assertEquals(DeviceSelection.index("1", 2), OptionalInt.of(0));
        assertEquals(DeviceSelection.index("2", 2), OptionalInt.of(1));
        assertEquals(DeviceSelection.index("0", 2), OptionalInt.empty());
        assertEquals(DeviceSelection.index("3", 2), OptionalInt.empty());
        assertEquals(DeviceSelection.index("-1", 2), OptionalInt.empty());
        assertEquals(DeviceSelection.index("+1", 2), OptionalInt.empty());
        assertEquals(DeviceSelection.index("99999999999", 2), OptionalInt.empty());
        assertEquals(DeviceSelection.index("1050:0406", 2), OptionalInt.empty());
    }

    @Test
    public void testResolve() {
        assertEquals(resolve("2"), List.of("Yubico YubiKey FIDO+CCID 01"));
        assertEquals(resolve("yubico yubikey fido+ccid"), List.of("Yubico YubiKey FIDO+CCID"));
        assertEquals(resolve("FIDO+CCID"), READERS.subList(0, 2));
        assertEquals(resolve("acr"), List.of("ACS ACR122U"));
        assertEquals(resolve("nothing"), List.of());
        // Out of range number is a name
        assertEquals(resolve("122"), List.of("ACS ACR122U"));
        assertEquals(resolve("4"), List.of());
    }

    @Test
    public void testOutcome() {
        assertEquals(DeviceSelection.outcome(new byte[]{CTAP2Error.CTAP1_ERR_SUCCESS.v}), TOUCHED);
        assertEquals(DeviceSelection.outcome(new byte[]{CTAP2Error.CTAP2_ERR_PIN_NOT_SET.v}), TOUCHED);
        assertEquals(DeviceSelection.outcome(new byte[]{CTAP2Error.CTAP2_ERR_PIN_INVALID.v}), TOUCHED);
        assertEquals(DeviceSelection.outcome(new byte[]{CTAP2Error.CTAP2_ERR_KEEPALIVE_CANCEL.v}), CANCELLED);
        assertEquals(DeviceSelection.outcome(new byte[]{CTAP2Error.CTAP2_ERR_USER_ACTION_TIMEOUT.v}), FAILED);
        assertEquals(DeviceSelection.outcome(new byte[]{CTAP2Error.CTAP2_ERR_PIN_BLOCKED.v}), FAILED);
        assertEquals(DeviceSelection.outcome(new byte[0]), FAILED);
    }

    @Test
    public void testCommand() {
        assertEquals(DeviceSelection.command(info("FIDO_2_0", "FIDO_2_1")), new byte[]{CTAP2Command.authenticatorSelection.cmd});
        var mc = DeviceSelection.command(info("U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE"));
        assertEquals(mc[0], CTAP2Command.authenticatorMakeCredential.cmd);
        var params = (ObjectNode) CTAP2ProtocolHelpers.cborMapper.readTree(Arrays.copyOfRange(mc, 1, mc.length));
        var pinAuth = params.get(Integer.toString(MakeCredentialCommandParameter.pinAuth.value()));
        assertNotNull(pinAuth);
        assertEquals(pinAuth.binaryValue().length, 0);
    }

    static AuthenticatorInfo info(String... versions) {
        var info = CTAP2ProtocolHelpers.mapper.createObjectNode();
        var array = info.putArray("versions");
        Arrays.stream(versions).forEach(array::add);
        return AuthenticatorInfo.of(info);
    }
}
