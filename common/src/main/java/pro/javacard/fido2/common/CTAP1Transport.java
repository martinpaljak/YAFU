// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import java.io.IOException;

public interface CTAP1Transport {
    byte[] transmitCTAP1(byte[] cmd) throws IOException;

    default void wink() throws IOException, UnsupportedOperationException {
        throw new UnsupportedOperationException("Wink operation not supported");
    }

    TransportMetadata getMetadata();
}
