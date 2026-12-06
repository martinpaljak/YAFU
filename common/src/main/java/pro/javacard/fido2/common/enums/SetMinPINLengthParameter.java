// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

public enum SetMinPINLengthParameter {
    newMinPINLength(1),
    minPinLengthRPIDs(2),
    forceChangePin(3);
    public final byte v;

    SetMinPINLengthParameter(int v) {
        this.v = (byte) v;
    }
}
