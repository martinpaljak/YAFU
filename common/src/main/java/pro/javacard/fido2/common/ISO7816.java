// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

// Names for ISO 7816-4, NFCCTAP and U2F raw message numerics
public final class ISO7816 {
    private ISO7816() {
    }

    public static final int SW_OK = 0x9000;
    public static final int SW_CONDITIONS_NOT_SATISFIED = 0x6985;
    public static final int SW_WRONG_DATA = 0x6A80;
    public static final int SW1_BYTES_REMAINING = 0x61;

    public static final int CLA_ISO = 0x00;
    public static final int CLA_PROPRIETARY = 0x80;
    public static final int CLA_PROPRIETARY_CHAINING = 0x90;

    public static final int INS_SELECT = 0xA4;
    public static final int P1_SELECT_AID = 0x04;
    public static final int INS_GET_RESPONSE = 0xC0;
    public static final int INS_NFCCTAP_MSG = 0x10;

    public static final int INS_U2F_REGISTER = 0x01;
    public static final int INS_U2F_AUTHENTICATE = 0x02;
    public static final int P1_U2F_ENFORCE_UP = 0x03;
    public static final int P1_U2F_DONT_ENFORCE_UP = 0x08;
    public static final byte U2F_REGISTER_RESERVED = 0x05;

    public static final int NONE = 0x00;
    public static final int LE_SHORT = 256;
    public static final int LE_EXTENDED = 65536;
    public static final int LC_SHORT = 255;
}
