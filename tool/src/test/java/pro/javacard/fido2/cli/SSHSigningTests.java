// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.cli;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;
import org.testng.Assert;
import org.testng.annotations.Test;
import pro.javacard.fido2.common.CTAP2ProtocolHelpers;
import pro.javacard.fido2.common.CTAP2Transport;
import pro.javacard.fido2.common.CryptoUtils;
import pro.javacard.fido2.common.PINProtocols;
import pro.javacard.fido2.common.PinUvAuth;
import pro.javacard.fido2.common.TransportMetadata;
import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.GetAssertionCommandParameter;
import pro.javacard.fido2.common.enums.GetAssertionResponseParameter;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.openssh.SSHSIG;
import tools.jackson.databind.JsonNode;
import tools.jackson.dataformat.cbor.CBORGenerator;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.Optional;

public class SSHSigningTests {
    static final byte[] MESSAGE = "Hello, World!\n".getBytes(StandardCharsets.UTF_8);
    static final byte[] CREDENTIAL = Hex.decode("00112233445566778899aabbccddeeff");
    static final String ORIGIN = "https://example.com";
    // {"x": true}
    static final byte[] EXTENSIONS = Hex.decode("a16178f5");
    static final String[] ALGORITHMS = {"secp256r1", "secp384r1", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};

    static KeyPair keypair(String algorithm) throws GeneralSecurityException {
        if (algorithm.startsWith("secp")) {
            var kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec(algorithm));
            return kpg.generateKeyPair();
        }
        if (algorithm.startsWith("ML-DSA")) {
            return KeyPairGenerator.getInstance(algorithm, new BouncyCastleProvider()).generateKeyPair();
        }
        return KeyPairGenerator.getInstance(algorithm).generateKeyPair();
    }

    static Signature signer(KeyPair kp) throws GeneralSecurityException {
        return switch (kp.getPrivate().getAlgorithm()) {
            case "EC" -> Signature.getInstance(kp.getPublic().getEncoded().length > 100 ? "SHA384withECDSA" : "SHA256withECDSA");
            case "Ed25519", "EdDSA" -> Signature.getInstance("Ed25519");
            default -> Signature.getInstance(kp.getPrivate().getAlgorithm(), new BouncyCastleProvider());
        };
    }

    // An authenticator with one credential, which answers getAssertion as a real one does
    static final class SoftAuthenticator implements CTAP2Transport {
        final KeyPair kp;
        final String rpId;
        final int flags;
        final byte[] extensions;
        int counter = 41;
        JsonNode request;

        SoftAuthenticator(KeyPair kp, String rpId, int flags, byte[] extensions) {
            this.kp = kp;
            this.rpId = rpId;
            this.flags = flags;
            this.extensions = extensions;
        }

        @Override
        public byte[] transmitCBOR(byte[] cmd) throws IOException {
            Assert.assertEquals(cmd[0], CTAP2Command.authenticatorGetAssertion.cmd);
            request = CTAP2ProtocolHelpers.cborMapper.readTree(cmd, 1, cmd.length - 1);
            Assert.assertEquals(param(GetAssertionCommandParameter.rpId).asString(), rpId);
            Assert.assertEquals(param(GetAssertionCommandParameter.allowList).get(0).get("id").binaryValue(), CREDENTIAL);
            Assert.assertTrue(param(GetAssertionCommandParameter.options).get("up").asBoolean());
            byte[] hash = param(GetAssertionCommandParameter.clientDataHash).binaryValue();
            Assert.assertEquals(hash.length, 32);

            byte[] authData = CryptoUtils.concatenate(PINProtocols.sha256(rpId.getBytes(StandardCharsets.UTF_8)), new byte[]{(byte) flags}, ByteBuffer.allocate(4).putInt(++counter).array(), extensions);
            try {
                Signature s = signer(kp);
                s.initSign(kp.getPrivate());
                s.update(authData);
                s.update(hash);
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                out.write(0x00);
                try (CBORGenerator g = (CBORGenerator) CTAP2ProtocolHelpers.cborMapper.createGenerator(out)) {
                    g.writeStartObject(null, 2);
                    g.writePropertyId(GetAssertionResponseParameter.authData.value());
                    g.writeBinary(authData);
                    g.writePropertyId(GetAssertionResponseParameter.signature.value());
                    g.writeBinary(s.sign());
                    g.writeEndObject();
                }
                return out.toByteArray();
            } catch (GeneralSecurityException e) {
                throw new IOException(e);
            }
        }

        JsonNode param(GetAssertionCommandParameter p) {
            return request.get(String.valueOf(p.value()));
        }

        @Override
        public byte[] transmitCTAP1(byte[] cmd) {
            throw new UnsupportedOperationException();
        }

        @Override
        public TransportMetadata getMetadata() {
            return null;
        }

        @Override
        public void close() {
        }
    }

    static SSHSIG sign(SoftAuthenticator device, SSHPublicKey identity, Optional<String> origin) throws IOException {
        var authenticator = SSHSigning.authenticator(device, identity, CREDENTIAL, PinUvAuth.ONE, null);
        return SSHSigning.sign(identity, authenticator, origin, SSHSigning.NAMESPACE, new ByteArrayInputStream(MESSAGE));
    }

    @Test
    public void testSignatures() throws Exception {
        for (String algorithm : ALGORITHMS) {
            KeyPair kp = keypair(algorithm);
            SSHPublicKey identity = SSHSigning.identity(kp.getPublic(), SSHSigning.APPLICATION);
            Assert.assertTrue(identity.getSSHType().startsWith("sk-"), algorithm);
            Assert.assertEquals(SSHSigning.application(identity), SSHSigning.APPLICATION);
            var device = new SoftAuthenticator(kp, SSHSigning.APPLICATION, 0x05, new byte[0]);

            for (var origin : List.of(Optional.<String>empty(), Optional.of(ORIGIN))) {
                SSHSIG sig = sign(device, identity, origin);
                Assert.assertEquals(sig.signature().type(), origin.map(o -> "webauthn-").orElse("") + identity.getSSHType());
                Assert.assertEquals(SSHSIG.from(sig.toArmored()).verify(SSHSigning.NAMESPACE, SSHSIG.Hash.SHA512, MESSAGE), identity, algorithm);
                Assert.assertNull(device.param(GetAssertionCommandParameter.pinAuth));
                Assert.assertNull(device.param(GetAssertionCommandParameter.extensions), "extensions would not fit the plain form");
            }
        }
    }

    @Test
    public void testExtensions() throws Exception {
        KeyPair kp = keypair("Ed25519");
        SSHPublicKey identity = SSHSigning.identity(kp.getPublic(), SSHSigning.APPLICATION);
        var device = new SoftAuthenticator(kp, SSHSigning.APPLICATION, 0x85, EXTENSIONS);
        // Extensions are signed, and only the WebAuthn form carries them to the verifier
        Assert.expectThrows(IllegalStateException.class, () -> sign(device, identity, Optional.empty()));
        SSHSIG sig = sign(device, identity, Optional.of(ORIGIN));
        Assert.assertEquals(SSHSIG.from(sig.toArmored()).verify(SSHSigning.NAMESPACE, SSHSIG.Hash.SHA512, MESSAGE), identity);
    }

    @Test
    public void testPinToken() throws Exception {
        KeyPair kp = keypair("secp256r1");
        SSHPublicKey identity = SSHSigning.identity(kp.getPublic(), "example.com");
        var device = new SoftAuthenticator(kp, "example.com", 0x05, new byte[0]);
        byte[] token = CryptoUtils.random(32);
        for (PinUvAuth protocol : PinUvAuth.values()) {
            var authenticator = SSHSigning.authenticator(device, identity, CREDENTIAL, protocol, token);
            SSHSigning.sign(identity, authenticator, Optional.empty(), "git", new ByteArrayInputStream(MESSAGE));
            byte[] hash = device.param(GetAssertionCommandParameter.clientDataHash).binaryValue();
            Assert.assertEquals(device.param(GetAssertionCommandParameter.pinAuth).binaryValue(), protocol.authenticate(token, hash));
            Assert.assertEquals(device.param(GetAssertionCommandParameter.pinProtocol).asInt(), protocol.number());
        }
        Assert.expectThrows(IllegalArgumentException.class, () -> SSHSigning.application(SSHPublicKey.fromJavaKey(kp.getPublic())));
    }
}
