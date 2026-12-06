// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum CTAP2Command {
    authenticatorMakeCredential(0x01),
    authenticatorGetAssertion(0x02),
    authenticatorGetInfo(0x04),
    authenticatorClientPIN(0x06),
    authenticatorReset(0x07),
    authenticatorGetNextAssertion(0x08),
    authenticatorBioEnrollment(0x09), // 2.1
    authenticatorCredentialManagement(0x0A), // 2.1
    authenticatorSelection(0x0B), // 2.1
    authenticatorLargeBlobs(0x0C), // 2.1
    authenticatorConfig(0x0D), // 2.1
    authenticatorBioEnrollmentPre(0x40), // 2.1 pre
    authenticatorCredentialManagementPre(0x41), // 2.1 pre

    // Proprietary commands
    vendorCBOR(0x50),
    vendorXCBOR(0x51);

    public final byte cmd;

    CTAP2Command(int b) {
        this.cmd = (byte) (b & 0xFF);
    }

    public static Optional<CTAP2Command> valueOf(byte v) {
        return Arrays.stream(values()).filter(command -> command.cmd == v).findFirst();
    }
}
