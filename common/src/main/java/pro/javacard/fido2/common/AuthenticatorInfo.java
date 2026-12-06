package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.GetInfoResponseParameter;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

// What authenticatorGetInfo told about the device: parsed once, so that nobody else reads the response
public record AuthenticatorInfo(List<String> versions, Map<String, Boolean> options, List<Integer> pinUvAuthProtocols) {
    public AuthenticatorInfo {
        versions = List.copyOf(versions);
        options = Map.copyOf(options);
        pinUvAuthProtocols = List.copyOf(pinUvAuthProtocols);
    }

    // From the response with named keys, as ctap2() returns it
    public static AuthenticatorInfo of(JsonNode info) {
        var versions = new ArrayList<String>();
        info.path(GetInfoResponseParameter.versions.name()).forEach(v -> versions.add(v.asString()));
        var options = new HashMap<String, Boolean>();
        info.path(GetInfoResponseParameter.options.name()).properties().forEach(e -> options.put(e.getKey(), e.getValue().asBoolean()));
        var protocols = new ArrayList<Integer>();
        info.path(GetInfoResponseParameter.pinUvAuthProtocols.name()).forEach(n -> protocols.add(n.asInt()));
        return new AuthenticatorInfo(versions, options, protocols);
    }

    public boolean has(CTAPVersion version) {
        return versions.contains(version.name());
    }

    // Empty if the device does not list the option
    public Optional<Boolean> option(String name) {
        return Optional.ofNullable(options.get(name));
    }
}
