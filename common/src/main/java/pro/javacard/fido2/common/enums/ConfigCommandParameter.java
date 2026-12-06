// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

// authenticatorConfig, 2.1
public enum ConfigCommandParameter {
    subCommand(1),
    subCommandParams(2),
    pinUvAuthProtocol(3),
    pinUvAuthParam(4);
    public final byte v;

    ConfigCommandParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<ConfigCommandParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.v == v).findFirst();
    }
}
