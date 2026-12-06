// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.CTAP2Error;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.OptionalInt;
import java.util.Set;
import java.util.function.Predicate;

import static pro.javacard.fido2.common.CTAP2ProtocolHelpers.cbor2object;
import static pro.javacard.fido2.common.CTAP2ProtocolHelpers.ctap2command;

// Picking one device out of several: by listing number, by name, or by touch
public final class DeviceSelection {
    private DeviceSelection() {
    }

    public enum Outcome {TOUCHED, CANCELLED, FAILED}

    // Versions that have authenticatorSelection
    static final Set<CTAPVersion> SELECTION_VERSIONS = Set.of(CTAPVersion.FIDO_2_1, CTAPVersion.FIDO_2_2, CTAPVersion.FIDO_2_3);

    // Throwaway makeCredential for pre 2.1 devices; the RP ID is not a valid domain
    static final String TOUCH_RP = ".dummy";
    static final byte[] TOUCH_USER = {0x01};
    static final int CLIENT_DATA_HASH_LEN = 32; // SHA-256

    // 1-based listing number, if q is one
    public static OptionalInt index(String q, int size) {
        if (!q.matches("[0-9]+"))
            return OptionalInt.empty();
        try {
            var n = Integer.parseInt(q);
            return n >= 1 && n <= size ? OptionalInt.of(n - 1) : OptionalInt.empty();
        } catch (NumberFormatException e) {
            return OptionalInt.empty();
        }
    }

    // Listing number, else the matches of the first tier that matches anything
    public static <T> List<T> resolve(List<T> items, String q, List<Predicate<T>> tiers) {
        var i = index(q, items.size());
        if (i.isPresent())
            return List.of(items.get(i.getAsInt()));
        return tiers.stream().map(t -> items.stream().filter(t).toList()).filter(l -> !l.isEmpty()).findFirst().orElse(List.of());
    }

    // authenticatorSelection (CTAP 2.1), else makeCredential with empty pinAuth (CTAP 2.0): both wait for a touch
    public static byte[] command(AuthenticatorInfo info) {
        if (SELECTION_VERSIONS.stream().anyMatch(info::has))
            return ctap2command(CTAP2Command.authenticatorSelection, new byte[0]);
        return new MakeCredentialCommand()
                .withClientDataHash(new byte[CLIENT_DATA_HASH_LEN])
                .withDomainName(TOUCH_RP)
                .withUserID(TOUCH_USER)
                .withAlgorithm(COSE.Algorithm.ES256.v)
                .withV1PinAuth(new byte[0])
                .build();
    }

    // Empty pinAuth gives PIN_NOT_SET or PIN_INVALID after the touch; SUCCESS if the device has no PIN support
    public static Outcome outcome(byte[] response) {
        if (response.length == 0)
            return Outcome.FAILED;
        return CTAP2Error.valueOf(response[0]).map(e -> switch (e) {
            case CTAP1_ERR_SUCCESS, CTAP2_ERR_PIN_NOT_SET, CTAP2_ERR_PIN_INVALID -> Outcome.TOUCHED;
            case CTAP2_ERR_KEEPALIVE_CANCEL -> Outcome.CANCELLED;
            default -> Outcome.FAILED;
        }).orElse(Outcome.FAILED);
    }

    // Blocks until touched, cancelled or timed out
    public static Outcome touch(CTAP2Transport transport) throws IOException {
        var resp = transport.transmitCBOR(ctap2command(CTAP2Command.authenticatorGetInfo, new byte[0]));
        if (resp.length == 0 || resp[0] != CTAP2Error.CTAP1_ERR_SUCCESS.v)
            return Outcome.FAILED;
        var info = AuthenticatorInfo.of(cbor2object(CTAP2Command.authenticatorGetInfo, Arrays.copyOfRange(resp, 1, resp.length)));
        return outcome(transport.transmitCBOR(command(info)));
    }
}
