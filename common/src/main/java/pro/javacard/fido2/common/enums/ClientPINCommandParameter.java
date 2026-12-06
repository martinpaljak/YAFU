// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum ClientPINCommandParameter {
    pinProtocol(1),
    subCommand(2),
    keyAgreement(3),
    pinAuth(4),
    newPinEnc(5),
    pinHashEnc(6),
    permissions(9), // 2.1
    rpId(0x0A); // 2.1
    private final byte v;

    ClientPINCommandParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<ClientPINCommandParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.value() == v).findFirst();
    }

    public byte value() {
        return v;
    }
}
