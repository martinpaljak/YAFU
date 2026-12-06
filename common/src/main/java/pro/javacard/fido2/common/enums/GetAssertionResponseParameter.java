// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum GetAssertionResponseParameter {
    credential(1),
    authData(2),
    signature(3),
    publicKeyCredentialUserEntity(4),
    numberOfCredentials(5),
    userSelected(6), // 2.1
    largeBlobKey(7), // 2.1
    unsignedExtensionOutputs(8); // 2.2
    private final byte v;

    GetAssertionResponseParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<GetAssertionResponseParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.value() == v).findFirst();
    }

    public byte value() {
        return v;
    }
}
