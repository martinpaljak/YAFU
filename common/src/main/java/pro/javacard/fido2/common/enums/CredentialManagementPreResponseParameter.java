// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum CredentialManagementPreResponseParameter {
    existingResidentCredentialsCount(1),
    maxPossibleRemainingResidentCredentialsCount(2),
    rp(3),
    rpIDHash(4),
    totalRPs(5),
    user(6),
    credentialID(7),
    publicKey(8),
    totalCredentials(9),
    credProtect(0x0A),

    largeBlobKey(0x0B),
    thirdPartyPayment(0x0C); // 2.2

    public final byte v;

    CredentialManagementPreResponseParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<CredentialManagementPreResponseParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.v == v).findFirst();
    }
}
