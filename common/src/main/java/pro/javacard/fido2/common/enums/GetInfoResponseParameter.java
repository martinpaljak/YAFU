// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common.enums;

import java.util.Arrays;
import java.util.Optional;

public enum GetInfoResponseParameter {
    versions(1),
    extensions(2),
    aaguid(3),
    options(4),
    maxMsgSize(5),
    pinUvAuthProtocols(6),
    // CTAP2.1
    maxCredentialCountInList(7),
    maxCredentialIdLength(8),
    transports(9),
    algorithms(0xA),
    maxSerializedLargeBlobArray(0xB),
    forcePINChange(0xC),
    minPINLength(0xD),
    firmwareVersion(0xE),
    maxCredBlobLength(0xF),
    maxRPIDsForSetMinPINLength(0x10),
    preferredPlatformUvAttempts(0x11),
    uvModality(0x12),
    certifications(0x13),
    remainingDiscoverableCredentials(0x14),
    vendorPrototypeConfigCommands(0x15),
    attestationFormats(0x16),
    uvCountSinceLastPinEntry(0x17),
    longTouchForReset(0x18),
    encIdentifier(0x19),
    transportsForReset(0x1A),
    pinComplexityPolicy(0x1B),
    pinComplexityPolicyURL(0x1C),
    maxPINLength(0x1D),
    encCredStoreState(0x1E), // 2.3
    authenticatorConfigCommands(0x1F); // 2.3
    private final byte v;

    GetInfoResponseParameter(int v) {
        this.v = (byte) v;
    }

    public static Optional<GetInfoResponseParameter> valueOf(byte v) {
        return Arrays.stream(values()).filter(e -> e.value() == v).findFirst();
    }

    public byte value() {
        return v;
    }
}
