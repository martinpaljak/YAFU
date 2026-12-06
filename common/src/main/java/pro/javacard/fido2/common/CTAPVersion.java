// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import java.util.List;

// Version string from authenticatorGetInfo; unknown ones are kept but never match a known version
public record CTAPVersion(String name, boolean supported) {
    public static final CTAPVersion U2F_V2 = new CTAPVersion("U2F_V2", true);
    public static final CTAPVersion FIDO_2_0 = new CTAPVersion("FIDO_2_0", true);
    public static final CTAPVersion FIDO_2_1_PRE = new CTAPVersion("FIDO_2_1_PRE", true);
    public static final CTAPVersion FIDO_2_1 = new CTAPVersion("FIDO_2_1", true);
    public static final CTAPVersion FIDO_2_2 = new CTAPVersion("FIDO_2_2", true);
    public static final CTAPVersion FIDO_2_3 = new CTAPVersion("FIDO_2_3", true);

    private static final List<CTAPVersion> KNOWN = List.of(U2F_V2, FIDO_2_0, FIDO_2_1_PRE, FIDO_2_1, FIDO_2_2, FIDO_2_3);

    public static CTAPVersion parse(String s) {
        return KNOWN.stream().filter(v -> v.name.equals(s)).findFirst().orElse(new CTAPVersion(s, false));
    }

    @Override
    public String toString() {
        return supported ? name : name + " (unsupported)";
    }
}
