// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum CTAP2Error {
    CTAP1_ERR_SUCCESS((byte) 0x00),
    CTAP1_ERR_INVALID_COMMAND((byte) 0x01),
    CTAP1_ERR_INVALID_PARAMETER((byte) 0x02),
    CTAP1_ERR_INVALID_LENGTH((byte) 0x03),
    CTAP1_ERR_INVALID_SEQ((byte) 0x04),
    CTAP1_ERR_TIMEOUT((byte) 0x05),
    CTAP1_ERR_CHANNEL_BUSY((byte) 0x06),
    CTAP1_ERR_LOCK_REQUIRED((byte) 0x0A),
    CTAP1_ERR_INVALID_CHANNEL((byte) 0x0B),
    CTAP2_ERR_CBOR_UNEXPECTED_TYPE((byte) 0x11),
    CTAP2_ERR_INVALID_CBOR((byte) 0x12),
    CTAP2_ERR_MISSING_PARAMETER((byte) 0x14),
    CTAP2_ERR_LIMIT_EXCEEDED((byte) 0x15),
    CTAP2_ERR_UNSUPPORTED_EXTENSION((byte) 0x16),
    CTAP2_ERR_FP_DATABASE_FULL((byte) 0x17),
    CTAP2_ERR_LARGE_BLOB_STORAGE_FULL((byte) 0x18),
    CTAP2_ERR_CREDENTIAL_EXCLUDED((byte) 0x19),
    CTAP2_ERR_PROCESSING((byte) 0x21),
    CTAP2_ERR_INVALID_CREDENTIAL((byte) 0x22),
    CTAP2_ERR_USER_ACTION_PENDING((byte) 0x23),
    CTAP2_ERR_OPERATION_PENDING((byte) 0x24),
    CTAP2_ERR_NO_OPERATIONS((byte) 0x25),
    CTAP2_ERR_UNSUPPORTED_ALGORITHM((byte) 0x26),
    CTAP2_ERR_OPERATION_DENIED((byte) 0x27),
    CTAP2_ERR_KEY_STORE_FULL((byte) 0x28),
    CTAP2_ERR_NOT_BUSY((byte) 0x29),
    CTAP2_ERR_NO_OPERATION_PENDING((byte) 0x2A),
    CTAP2_ERR_UNSUPPORTED_OPTION((byte) 0x2B),
    CTAP2_ERR_INVALID_OPTION((byte) 0x2C),
    CTAP2_ERR_KEEPALIVE_CANCEL((byte) 0x2D),
    CTAP2_ERR_NO_CREDENTIALS((byte) 0x2E),
    CTAP2_ERR_USER_ACTION_TIMEOUT((byte) 0x2F),
    CTAP2_ERR_NOT_ALLOWED((byte) 0x30),
    CTAP2_ERR_PIN_INVALID((byte) 0x31),
    CTAP2_ERR_PIN_BLOCKED((byte) 0x32),
    CTAP2_ERR_PIN_AUTH_INVALID((byte) 0x33),
    CTAP2_ERR_PIN_AUTH_BLOCKED((byte) 0x34),
    CTAP2_ERR_PIN_NOT_SET((byte) 0x35),
    CTAP2_ERR_PIN_REQUIRED((byte) 0x36),
    CTAP2_ERR_PIN_POLICY_VIOLATION((byte) 0x37),
    CTAP2_ERR_PIN_TOKEN_EXPIRED((byte) 0x38),
    CTAP2_ERR_REQUEST_TOO_LARGE((byte) 0x39),
    CTAP2_ERR_ACTION_TIMEOUT((byte) 0x3A),
    CTAP2_ERR_UP_REQUIRED((byte) 0x3B),
    CTAP2_ERR_UV_BLOCKED((byte) 0x3C),
    CTAP2_ERR_INTEGRITY_FAILURE((byte) 0x3D),
    CTAP2_ERR_INVALID_SUBCOMMAND((byte) 0x3E),
    CTAP2_ERR_UV_INVALID((byte) 0x3F),
    CTAP2_ERR_UNAUTHORIZED_PERMISSION((byte) 0x40),
    CTAP1_ERR_OTHER((byte) 0x7F),
    CTAP2_ERR_SPEC_LAST((byte) 0xDF),
    CTAP2_ERR_EXTENSION_FIRST((byte) 0xE0),
    CTAP2_ERR_EXTENSION_LAST((byte) 0xEF),
    CTAP2_ERR_VENDOR_FIRST((byte) 0xF0),
    CTAP2_ERR_VENDOR_LAST((byte) 0xFF);

    public final byte v;

    CTAP2Error(byte v) {
        this.v = v;
    }

    public static Optional<CTAP2Error> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.v == v).findFirst();
    }
}
