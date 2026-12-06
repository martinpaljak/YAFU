package pro.javacard.fido2.common;

import java.util.Optional;
import java.util.Set;

// toString() gives a one line description of what the transport reported
public abstract class TransportMetadata {

    public abstract Optional<String> getDeviceVersion();

    public abstract String getDeviceName();

    public abstract Set<CTAPVersion> getTransportVersions();
}
