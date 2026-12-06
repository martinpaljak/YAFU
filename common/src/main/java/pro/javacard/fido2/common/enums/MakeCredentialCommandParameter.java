// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum MakeCredentialCommandParameter {
    clientDataHash(1),
    rp(2),
    user(3),
    pubKeyCredParams(4),
    excludeList(5),
    extensions(6),
    options(7),
    pinAuth(8),
    pinProtocol(9),

    enterpriseAttestation(0x0A), // 2.1
    attestationFormatsPreference(0x0B); // 2.2
    private final byte v;

    MakeCredentialCommandParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<MakeCredentialCommandParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.value() == v).findFirst();
    }

    public byte value() {
        return v;
    }
}
