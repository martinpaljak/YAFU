// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum MakeCredentialResponseParameter {
    fmt(1),
    authData(2),
    attStmt(3),
    epAtt(4), // 2.1
    largeBlobKey(5), // 2.1
    unsignedExtensionOutputs(6); // 2.2
    private final byte v;

    MakeCredentialResponseParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<MakeCredentialResponseParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.value() == v).findFirst();
    }

    public byte value() {
        return v;
    }
}
