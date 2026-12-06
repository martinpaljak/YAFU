// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum CredentialManagementSubCommand {
    getCredsMetadata(1),
    enumerateRPsBegin(2),
    enumerateRPsGetNextRP(3),
    enumerateCredentialsBegin(4),
    enumerateCredentialsGetNextCredential(5),
    deleteCredential(6),
    updateUserInformation(7); // 2.1

    public final byte v;

    CredentialManagementSubCommand(int v) {
        this.v = (byte) v;
    }

    public static Optional<CredentialManagementSubCommand> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.v == v).findFirst();
    }
}
