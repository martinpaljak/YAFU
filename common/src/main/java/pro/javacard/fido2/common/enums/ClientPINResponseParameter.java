// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum ClientPINResponseParameter {
    keyAgreement(1),
    pinToken(2),
    retries(3),
    powerCycleState(4), // 2.1
    uvRetries(5); // 2.1

    public final byte v;

    ClientPINResponseParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<ClientPINResponseParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.v == v).findFirst();
    }
}
