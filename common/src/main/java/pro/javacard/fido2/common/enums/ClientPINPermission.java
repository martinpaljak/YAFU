// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

// pinUvAuthToken permission bits, 2.1
public enum ClientPINPermission {
    mc(0x01),
    ga(0x02),
    cm(0x04),
    be(0x08),
    lbw(0x10),
    acfg(0x20);

    public final byte v;

    ClientPINPermission(int v) {
        this.v = (byte) v;
    }
}
