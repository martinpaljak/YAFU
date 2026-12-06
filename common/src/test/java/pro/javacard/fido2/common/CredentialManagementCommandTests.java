// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.GetInfoResponseParameter;
import org.testng.annotations.Test;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

import java.util.Arrays;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;
import static pro.javacard.fido2.common.enums.CTAP2Command.authenticatorCredentialManagement;
import static pro.javacard.fido2.common.enums.CTAP2Command.authenticatorCredentialManagementPre;
import static pro.javacard.fido2.common.CredentialManagementCommand.MGMT_OPTION;
import static pro.javacard.fido2.common.CredentialManagementCommand.PREVIEW_OPTION;

public class CredentialManagementCommandTests {

    static ObjectNode info(String version, String... options) {
        var info = JsonNodeFactory.instance.objectNode();
        info.putArray(GetInfoResponseParameter.versions.name()).add(CTAPVersion.FIDO_2_0.name()).add(version);
        var opts = info.putObject(GetInfoResponseParameter.options.name());
        for (var o : options)
            opts.put(o, true);
        return info;
    }

    @Test
    public void testCommand() {
        assertEquals(CredentialManagementCommand.command(AuthenticatorInfo.of(info(CTAPVersion.FIDO_2_1.name(), MGMT_OPTION))), authenticatorCredentialManagement);
        assertEquals(CredentialManagementCommand.command(AuthenticatorInfo.of(info(CTAPVersion.FIDO_2_1.name(), MGMT_OPTION, PREVIEW_OPTION))), authenticatorCredentialManagement);
        assertEquals(CredentialManagementCommand.command(AuthenticatorInfo.of(info(CTAPVersion.FIDO_2_0.name(), PREVIEW_OPTION))), authenticatorCredentialManagementPre);
        assertEquals(CredentialManagementCommand.command(AuthenticatorInfo.of(info(CTAPVersion.FIDO_2_1_PRE.name()))), authenticatorCredentialManagementPre);
        assertThrows(CTAPProtocolError.class, () -> CredentialManagementCommand.command(AuthenticatorInfo.of(info(CTAPVersion.FIDO_2_1.name()))));
    }

    @Test
    public void testCommandFalseOption() {
        var info = info(CTAPVersion.FIDO_2_1.name(), PREVIEW_OPTION);
        ((ObjectNode) info.get(GetInfoResponseParameter.options.name())).put(MGMT_OPTION, false);
        assertEquals(CredentialManagementCommand.command(AuthenticatorInfo.of(info)), authenticatorCredentialManagementPre);
    }

    @Test
    public void testBuildCommandByte() {
        assertEquals(CredentialManagementCommand.getNextRP().build()[0], authenticatorCredentialManagementPre.cmd);
        assertEquals(CredentialManagementCommand.getNextRP().withCommand(authenticatorCredentialManagementPre).build()[0], authenticatorCredentialManagementPre.cmd);
        var fin = CredentialManagementCommand.getNextRP().withCommand(authenticatorCredentialManagement).build();
        var pre = CredentialManagementCommand.getNextRP().withCommand(authenticatorCredentialManagementPre).build();
        assertEquals(fin[0], authenticatorCredentialManagement.cmd);
        // Same body, only the command byte differs
        assertEquals(Arrays.copyOfRange(fin, 1, fin.length), Arrays.copyOfRange(pre, 1, pre.length));
    }
}
