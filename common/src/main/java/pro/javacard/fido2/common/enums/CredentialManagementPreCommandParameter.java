// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum CredentialManagementPreCommandParameter {
    subCommand(1),
    subCommandParams(2),
    pinProtocol(3),
    pinAuth(4);
    public final byte v;

    CredentialManagementPreCommandParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<CredentialManagementPreCommandParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.v == v).findFirst();
    }
}
