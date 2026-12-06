// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.GetInfoResponseParameter;
import org.bouncycastle.util.encoders.Hex;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static pro.javacard.fido2.common.CBORDiag.diag;

public class CBORDiagTests {
    // authenticatorGetInfo response body of a YubiKey 5.4.3
    static final String YUBIKEY = "ac0183665532465f5632684649444f5f325f306c4649444f5f325f315f50524502826b6372656450726f746563746b686d61632d7365637265740350ee882879721c491397753dfcce97072a04a562726bf5627570f564706c6174f469636c69656e7450696ef57563726564656e7469616c4d676d7450726576696577f5051904b00682020107080818800981637573620a82a263616c672664747970656a7075626c69632d6b6579a263616c672764747970656a7075626c69632d6b65790d040e1a00050403";

    @Test
    public void testGetInfo() {
        var expected = """
                {
                  / versions / 1: ["U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE"],
                  / extensions / 2: ["credProtect", "hmac-secret"],
                  / aaguid / 3: h'ee882879721c491397753dfcce97072a',
                  / options / 4: {
                    "rk": true,
                    "up": true,
                    "plat": false,
                    "clientPin": true,
                    "credentialMgmtPreview": true
                  },
                  / maxMsgSize / 5: 1200,
                  / pinUvAuthProtocols / 6: [2, 1],
                  / maxCredentialCountInList / 7: 8,
                  / maxCredentialIdLength / 8: 128,
                  / transports / 9: ["usb"],
                  / algorithms / 10: [
                    {
                      "alg": -7,
                      "type": "public-key"
                    },
                    {
                      "alg": -8,
                      "type": "public-key"
                    }
                  ],
                  / minPINLength / 13: 4,
                  / firmwareVersion / 14: 328707
                }""";
        assertEquals(diag(Hex.decode(YUBIKEY), GetInfoResponseParameter::valueOf), expected);
    }

    @Test
    public void testLogNames() {
        var info = Hex.decode(YUBIKEY);
        var cmd = CTAP2Command.authenticatorGetInfo;
        assertEquals(diag(info, CTAP2ProtocolHelpers.logNames(cmd, false)), diag(info, GetInfoResponseParameter::valueOf));
        assertEquals(diag(info, CTAP2ProtocolHelpers.logNames(cmd, true)), diag(info));
    }

    @Test
    public void testUnknownTopLevelKey() {
        // {1: 1, 99: 2, "z": null}
        assertEquals(diag(Hex.decode("a30101186302617af6"), GetInfoResponseParameter::valueOf),
                "{\n  / versions / 1: 1,\n  99: 2,\n  \"z\": null\n}");
    }

    @Test
    public void testCOSEKey() {
        // {1: 2, 3: -7, -1: 1, -2: h'0102', "1": "one"}, nested in a top-level map, so no names
        assertEquals(diag(Hex.decode("a101a5010203262001214201026131636f6e65"), GetInfoResponseParameter::valueOf),
                "{\n  / versions / 1: {\n    1: 2,\n    3: -7,\n    -1: 1,\n    -2: h'0102',\n    \"1\": \"one\"\n  }\n}");
    }

    @Test
    public void testEscaping() {
        // text with a quote, a backslash, a newline and a control character
        assertEquals(diag(Hex.decode("686122625c630a6401")), "\"a\\\"b\\\\c\\nd\\u0001\"");
    }

    @Test
    public void testEmpty() {
        assertEquals(diag(Hex.decode("a0")), "{}");
        assertEquals(diag(Hex.decode("80")), "[]");
        assertEquals(diag(Hex.decode("40")), "h''");
        assertEquals(diag(new byte[0]), "");
        // [[], {}]
        assertEquals(diag(Hex.decode("8280a0")), "[\n  [],\n  {}\n]");
    }

    @Test
    public void testScalars() {
        // [0, 23, 24, -1, -25, 4294967296, true, false, null]
        assertEquals(diag(Hex.decode("89001718182038181b0000000100000000f5f4f6")),
                "[0, 23, 24, -1, -25, 4294967296, true, false, null]");
    }
}
