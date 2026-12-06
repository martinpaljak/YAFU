// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum ConfigSubCommand {
    enableEnterpriseAttestation(0x01),
    toggleAlwaysUv(0x02),
    setMinPINLength(0x03),
    vendorPrototype(0xFF);
    public final byte v;

    ConfigSubCommand(int v) {
        this.v = (byte) v;
    }

    public static Optional<ConfigSubCommand> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.v == v).findFirst();
    }
}
