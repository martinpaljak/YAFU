// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

public enum ClientPINCommandSubCommand {
    getReries(1),
    getKeyAgreement(2),
    setPIN(3),
    changePIN(4),
    getPINToken(5),
    getPinUvAuthTokenUsingUvWithPermissions(6), // 2.1
    getUVRetries(7), // 2.1
    getPinUvAuthTokenUsingPinWithPermissions(9); // 2.1

    private final byte v;

    ClientPINCommandSubCommand(int v) {
        this.v = (byte) v;
    }

    public byte value() {
        return v;
    }
}
