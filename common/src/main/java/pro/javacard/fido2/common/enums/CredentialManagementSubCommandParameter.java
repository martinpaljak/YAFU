// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

public enum CredentialManagementSubCommandParameter {
    rpIDHash(1),
    credentialID(2),
    user(3); // 2.1

    public final byte v;

    CredentialManagementSubCommandParameter(int v) {
        this.v = (byte) v;
    }
}
