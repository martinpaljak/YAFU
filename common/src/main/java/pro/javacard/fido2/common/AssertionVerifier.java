// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import org.bouncycastle.util.encoders.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;

public class AssertionVerifier {
    private static final Logger logger = LoggerFactory.getLogger(AssertionVerifier.class);

    public static boolean verify(AuthenticatorData authenticatorData, byte[] clientDataHash, byte[] signature, PublicKey publicKey) {
        logger.debug("Signature: " + Hex.toHexString(signature));
        try {
            final Signature verifier = COSE.Algorithm.of(publicKey).verifier();
            // Verify assertion, if pubkey given
            verifier.initVerify(publicKey);
            verifier.update(authenticatorData.getBytes());
            verifier.update(clientDataHash);
            if (verifier.verify(signature)) {
                logger.info("Verified OK.");
                return true;
            } else {
                logger.warn("Not verified!");
                return false;
            }

        } catch (GeneralSecurityException e) {
            logger.error("Failed to verify assertion: " + e.getMessage(), e);
            return false;
        }
    }
}
