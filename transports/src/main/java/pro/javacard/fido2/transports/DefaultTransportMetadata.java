// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.transports;

import pro.javacard.fido2.common.CTAPVersion;
import pro.javacard.fido2.common.TransportMetadata;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class DefaultTransportMetadata extends TransportMetadata {
    private final String deviceVersion;
    private final String deviceName;
    private final String details;
    private final Set<CTAPVersion> transportVersions = new LinkedHashSet<>();

    enum Capability {
        WINK(USBTransport.CAPABILITY_WINK),
        CBOR(USBTransport.CAPABILITY_CBOR),
        NMSG(USBTransport.CAPABILITY_NMSG);

        final byte mask;

        Capability(byte mask) {
            this.mask = mask;
        }

        static String names(byte capabilities) {
            var names = Arrays.stream(values()).filter(c -> (capabilities & c.mask) == c.mask).map(Enum::name).collect(Collectors.joining(" "));
            return names.isEmpty() ? "none" : names;
        }
    }

    // From CTAPHID_INIT response
    DefaultTransportMetadata(int ctaphid, String version, String deviceName, byte capabilities) {
        this.deviceName = deviceName;
        this.deviceVersion = version;
        this.details = String.format("CTAPHID %d, device %s, capabilities %s", ctaphid, version, Capability.names(capabilities));
        if (!((capabilities & USBTransport.CAPABILITY_NMSG) == USBTransport.CAPABILITY_NMSG)) {
            transportVersions.add(CTAPVersion.U2F_V2);
        }
        if ((capabilities & USBTransport.CAPABILITY_CBOR) == USBTransport.CAPABILITY_CBOR)
            transportVersions.add(CTAPVersion.FIDO_2_0);
    }

    // From SELECT response (and getInfo versions)
    DefaultTransportMetadata(String deviceName, CTAPVersion selected, Collection<CTAPVersion> versions) {
        this.deviceName = deviceName;
        this.deviceVersion = null;
        this.details = "SELECT " + selected;
        this.transportVersions.addAll(versions);
    }

    @Override
    public Optional<String> getDeviceVersion() {
        return Optional.ofNullable(deviceVersion);
    }

    @Override
    public String getDeviceName() {
        return deviceName;
    }

    @Override
    public Set<CTAPVersion> getTransportVersions() {
        return Collections.unmodifiableSet(transportVersions);
    }

    @Override
    public String toString() {
        return String.format("%s (%s)", deviceName, details);
    }
}
