// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum GetAssertionCommandParameter {
    rpId(1),
    clientDataHash(2),
    allowList(3),
    extensions(4),
    options(5),
    pinAuth(6),
    pinProtocol(7);
    private final byte v;

    GetAssertionCommandParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<GetAssertionCommandParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.value() == v).findFirst();
    }

    public byte value() {
        return v;
    }
}
