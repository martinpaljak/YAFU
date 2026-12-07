// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.cli;

import pro.javacard.fido2.common.CTAP2ProtocolHelpers;
import pro.javacard.fido2.common.CTAP2Transport;
import pro.javacard.fido2.common.GetAssertionCommand;
import pro.javacard.fido2.common.PinUvAuth;
import pro.javacard.fido2.common.enums.GetAssertionResponseParameter;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.SSHSigner;
import pro.javacard.ssh.openssh.SSHSIG;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.function.Function;

// SSH signatures made by an authenticator that yafu talks to directly, with no SSH agent.
// The SSH formats are those of ssh-core; this class only turns a signing request into getAssertion.
final class SSHSigning {
    static final String NAMESPACE = "file";
    static final String APPLICATION = "ssh:";

    private SSHSigning() {
    }

    // The SSH key of a credential: its public key and its RP ID as the application
    static SSHPublicKey identity(PublicKey key, String application) {
        return SSHPublicKey.fromJavaKey(key).toFIDO(application.getBytes(StandardCharsets.UTF_8));
    }

    static String application(SSHPublicKey identity) {
        if (!(identity.getContainer() instanceof SSHPublicKey.SSHFIDOPublicKey fido)) {
            throw new IllegalArgumentException("Not a security key: " + identity.getSSHType());
        }
        return new String(fido.appdata(), StandardCharsets.UTF_8);
    }

    // The authenticator behind the transport, signing with one credential of the identity. Touch is
    // always asked for. With a PIN token the assertion is also user verified.
    static Function<byte[], SSHSigner.Assertion> authenticator(CTAP2Transport transport, SSHPublicKey identity, byte[] credential, PinUvAuth protocol, byte[] token) {
        var application = application(identity);
        return hash -> {
            var command = new GetAssertionCommand()
                    .withDomain(application)
                    .withClientDataHash(hash)
                    .withAllowed(credential)
                    .withOption("up", true);
            if (token != null) {
                command.withPinAuth(protocol.authenticate(token, hash)).withPinProtocol(protocol.number());
            }
            return assertion(CTAP2ProtocolHelpers.ctap2(command.build(), transport));
        };
    }

    static SSHSigner.Assertion assertion(ObjectNode response) {
        var authData = response.get(GetAssertionResponseParameter.authData.name()).binaryValue();
        var signature = response.get(GetAssertionResponseParameter.signature.name()).binaryValue();
        return SSHSigner.Assertion.fromAuthenticatorData(authData, signature);
    }

    // SSHSIG of the message. With an origin the signature has the WebAuthn form, as if a browser
    // at that origin had asked for it; without, the plain form of OpenSSH security keys.
    static SSHSIG sign(SSHPublicKey identity, Function<byte[], SSHSigner.Assertion> authenticator, Optional<String> origin, String namespace, InputStream message) throws IOException {
        var signer = origin.map(o -> SSHSigner.webauthn(identity, o, authenticator)).orElseGet(() -> SSHSigner.fido(identity, authenticator));
        try {
            return SSHSIG.sign(signer, namespace, SSHSIG.Hash.SHA512, message).get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted", e);
        } catch (ExecutionException e) {
            throw new IOException(e.getCause().getMessage(), e.getCause());
        }
    }
}
