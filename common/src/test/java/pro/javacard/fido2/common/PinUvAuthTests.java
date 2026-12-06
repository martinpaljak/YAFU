// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.ClientPINCommandSubCommand;
import pro.javacard.fido2.common.enums.ClientPINPermission;
import org.bouncycastle.util.encoders.Hex;
import org.testng.annotations.Test;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.testng.Assert.*;
import static pro.javacard.fido2.common.PINProtocols.*;

public class PinUvAuthTests {
    static final byte[] MESSAGE = "clientDataHash".getBytes(StandardCharsets.UTF_8);
    static final byte[] PLAIN = new byte[2 * AES_BLOCK];

    // Host and simulated authenticator derive the same secret; encrypt on one side, decrypt and verify on the other
    static void roundTrip(PinUvAuth p, int secretLength, int ivLength, int macLength) {
        var host = P256.ephemeral();
        var card = P256.ephemeral();
        var hostSecret = p.shared_secret((ECPublicKey) card.getPublic(), host);
        var cardSecret = p.shared_secret((ECPublicKey) host.getPublic(), card);
        assertEquals(hostSecret, cardSecret);
        assertEquals(hostSecret.length, secretLength);

        var plain = Arrays.copyOf("pinUvAuthToken".getBytes(StandardCharsets.UTF_8), PLAIN.length);
        var enc = p.encrypt(cardSecret, plain);
        assertEquals(enc.length, ivLength + plain.length);
        assertEquals(p.decrypt(hostSecret, enc), plain);

        var mac = p.authenticate(hostSecret, MESSAGE);
        assertEquals(mac.length, macLength);
        assertEquals(p.authenticate(cardSecret, MESSAGE), mac);
    }

    @Test
    public void testOneRoundTrip() {
        roundTrip(PinUvAuth.ONE, 32, 0, 16);
    }

    @Test
    public void testTwoRoundTrip() {
        roundTrip(PinUvAuth.TWO, 64, AES_BLOCK, 32);
    }

    @Test
    public void testOneIsLegacy() {
        var host = P256.ephemeral();
        var card = P256.ephemeral();
        var secret = shared_secret((ECPublicKey) card.getPublic(), host);
        assertEquals(PinUvAuth.ONE.shared_secret((ECPublicKey) card.getPublic(), host), secret);
        assertEquals(PinUvAuth.ONE.encrypt(secret, PLAIN), aes256_encrypt(secret, PLAIN));
        assertEquals(PinUvAuth.ONE.authenticate(secret, MESSAGE), left16(hmac_sha256(secret, MESSAGE)));
    }

    @Test
    public void testTwoKeyHalves() {
        var host = P256.ephemeral();
        var card = P256.ephemeral();
        var secret = PinUvAuth.TWO.shared_secret((ECPublicKey) card.getPublic(), host);
        // HMAC key is the first half of the shared secret, a token is used as is
        assertEquals(PinUvAuth.TWO.authenticate(secret, MESSAGE), hmac_sha256(Arrays.copyOf(secret, 32), MESSAGE));
        var token = CryptoUtils.random(32);
        assertEquals(PinUvAuth.TWO.authenticate(token, MESSAGE), hmac_sha256(token, MESSAGE));
        // AES key is the second half
        var enc = PinUvAuth.TWO.encrypt(secret, PLAIN);
        var iv = Arrays.copyOf(enc, AES_BLOCK);
        assertEquals(aes256_decrypt(Arrays.copyOfRange(secret, 32, 64), iv, Arrays.copyOfRange(enc, AES_BLOCK, enc.length)), PLAIN);
    }

    static ObjectNode request(String rpId) {
        var cmd = CTAP2Commands.make_getPinUvAuthToken(PinUvAuth.TWO, "1234", (ECPublicKey) P256.ephemeral().getPublic(), P256.ephemeral(), ClientPINPermission.cm.v, rpId);
        assertEquals(cmd[0], CTAP2Command.authenticatorClientPIN.cmd);
        return (ObjectNode) CTAP2ProtocolHelpers.cborMapper.readTree(Arrays.copyOfRange(cmd, 1, cmd.length));
    }

    static List<String> keys(ObjectNode n) {
        var r = new ArrayList<String>();
        n.propertyNames().forEach(r::add);
        return r;
    }

    @Test
    public void testTokenRequest() {
        var req = request(null);
        assertEquals(keys(req), List.of("1", "2", "3", "6", "9"));
        assertEquals(req.get("1").asInt(), PinUvAuth.TWO.number());
        assertEquals(req.get("2").asInt(), ClientPINCommandSubCommand.getPinUvAuthTokenUsingPinWithPermissions.value());
        assertEquals(req.get("6").binaryValue().length, AES_BLOCK + AES_BLOCK);
        assertEquals(req.get("9").asInt(), ClientPINPermission.cm.v);

        req = request("example.com");
        assertEquals(keys(req), List.of("1", "2", "3", "6", "9", "10"));
        assertEquals(req.get("10").asString(), "example.com");
    }

    @Test
    public void testPreferred() {
        assertEquals(PinUvAuth.preferred(true, List.of(2, 1)), Optional.of(PinUvAuth.TWO));
        assertEquals(PinUvAuth.preferred(true, List.of(1)), Optional.of(PinUvAuth.ONE));
        assertEquals(PinUvAuth.preferred(false, List.of(2, 1)), Optional.empty());
        assertEquals(PinUvAuth.preferred(true, List.of(3, 4)), Optional.empty());
    }

    @Test
    public void testPreferredFromGetInfo() {
        var info = CTAP2ProtocolHelpers.cbor2object(CTAP2Command.authenticatorGetInfo, Hex.decode(CBORDiagTests.YUBIKEY));
        // credentialMgmtPreview device without pinUvAuthToken: legacy
        assertEquals(PinUvAuth.preferred(AuthenticatorInfo.of(info)), Optional.empty());
        ((ObjectNode) info.get("options")).put(PinUvAuth.TOKEN_OPTION, true);
        assertEquals(PinUvAuth.preferred(AuthenticatorInfo.of(info)), Optional.of(PinUvAuth.TWO));
    }
}
