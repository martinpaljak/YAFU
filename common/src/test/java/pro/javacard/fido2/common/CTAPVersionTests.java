// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import org.testng.annotations.Test;

import java.util.Set;

import static org.testng.Assert.*;

public class CTAPVersionTests {

    @Test
    public void testKnown() {
        assertSame(CTAPVersion.parse("FIDO_2_3"), CTAPVersion.FIDO_2_3);
        assertEquals(CTAPVersion.parse("FIDO_2_0").toString(), "FIDO_2_0");
    }

    @Test
    public void testUnknown() {
        var v = CTAPVersion.parse("FIDO_2_4");
        assertFalse(v.supported());
        assertEquals(v.name(), "FIDO_2_4");
        assertEquals(v.toString(), "FIDO_2_4 (unsupported)");
        assertFalse(Set.of(v).contains(CTAPVersion.FIDO_2_0));
    }
}
