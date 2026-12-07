// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.CTAP2Error;
import pro.javacard.fido2.common.enums.ClientPINCommandParameter;
import pro.javacard.fido2.common.enums.ClientPINResponseParameter;
import pro.javacard.fido2.common.enums.ConfigCommandParameter;
import pro.javacard.fido2.common.enums.CredentialManagementPreCommandParameter;
import pro.javacard.fido2.common.enums.CredentialManagementPreResponseParameter;
import pro.javacard.fido2.common.enums.GetAssertionCommandParameter;
import pro.javacard.fido2.common.enums.GetAssertionResponseParameter;
import pro.javacard.fido2.common.enums.GetInfoResponseParameter;
import pro.javacard.fido2.common.enums.MakeCredentialCommandParameter;
import pro.javacard.fido2.common.enums.MakeCredentialResponseParameter;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.ObjectWriter;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;
import tools.jackson.dataformat.cbor.CBORMapper;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.*;
import java.util.function.Function;

import static pro.javacard.fido2.common.enums.CTAP2Error.CTAP1_ERR_SUCCESS;
import static pro.javacard.fido2.common.enums.CTAP2Error.valueOf;
import static pro.javacard.fido2.common.CryptoUtils.concatenate;

@SuppressWarnings({"deprecation", "rawtypes"})
public class CTAP2ProtocolHelpers {
    private static final Logger logger = LoggerFactory.getLogger(CTAP2ProtocolHelpers.class);

    public static final ObjectMapper cborMapper = new CBORMapper();
    // We have numerics in visual
    public static final ObjectMapper mapper = JsonMapper.builder().disable(JsonWriteFeature.QUOTE_PROPERTY_NAMES).build();

    private static PrintStream protocolDebug = null;

    public static void setProtocolDebug(OutputStream debug) {
        protocolDebug = new PrintStream(debug, true, StandardCharsets.UTF_8);
    }

    public static final ObjectWriter pretty = mapper.writerWithDefaultPrettyPrinter();

    public static String pretty(JsonNode node) throws IOException {
        return pretty.writeValueAsString(node);
    }

    public static final byte[] FIDO_AID = Hex.decode("A0000006472F0001");

    // Recursive and makes a copy of the node
    public static JsonNode hexify(JsonNode node) {
        return hexify_(node.deepCopy());
    }

    static JsonNode hexify_(JsonNode node) {
        if (node.isArray()) {
            ArrayNode hexified = mapper.createArrayNode();
            node.forEach(e -> hexified.add(hexify_(e)));
            return hexified;
        } else if (node.isObject()) {
            ObjectNode obj = (ObjectNode) node;
            obj.propertyNames().forEach(fn -> obj.set(fn, hexify_(obj.get(fn))));
            return obj;
        } else if (node.isBinary()) {
            byte[] bytes = node.binaryValue();
            return new StringNode(bytes.length + " " + Hex.toHexString(bytes));
        }
        return node;
    }

    // Response parsing helpers
    public static CTAP2Error status(byte[] response) {
        return CTAP2Error.valueOf(response[0]).orElseThrow(() -> new RuntimeException("Unknown status: " + response[0]));
    }

    public static ObjectNode payload(byte[] response) {
        CTAP2Error status = status(response);
        if (status != CTAP1_ERR_SUCCESS)
            throw new RuntimeException("Response is not success: " + status);
        return (ObjectNode) cborMapper.readTree(Arrays.copyOfRange(response, 1, response.length));
    }

    public static byte[] ctap2command(CTAP2Command command, byte[] payload) {
        return concatenate(new byte[]{command.cmd}, payload);
    }

    public static byte[] ctap2command(CTAP2Command command, Map<Object, Object> payload) {
        return ctap2command(command, cborMapper.writeValueAsBytes(payload));
    }

    public static <V extends Enum> ObjectNode translateKeys(Function<Byte, Optional<V>> table, ObjectNode obj) {
        ObjectNode fresh = JsonNodeFactory.instance.objectNode();
        obj.propertyNames().forEach(fn -> {
            fresh.set(table.apply(Byte.valueOf(fn)).map(V::name).orElse("UNKNOWN " + fn), obj.get(fn));
        });
        return fresh;
    }

    public static ObjectNode cbor2object(CTAP2Command command, byte[] cbor_response) {
        if (cbor_response.length > 1) {
            ObjectNode cborRespopnse = (ObjectNode) cborMapper.readTree(cbor_response);

            switch (command) {
                case authenticatorGetInfo:
                    return translateKeys(GetInfoResponseParameter::valueOf, cborRespopnse);
                case authenticatorMakeCredential:
                    return translateKeys(MakeCredentialResponseParameter::valueOf, cborRespopnse);
                case authenticatorGetAssertion:
                    return translateKeys(GetAssertionResponseParameter::valueOf, cborRespopnse);
                case authenticatorClientPIN:
                    return translateKeys(ClientPINResponseParameter::valueOf, cborRespopnse);
                case authenticatorCredentialManagement:
                case authenticatorCredentialManagementPre:
                    return translateKeys(CredentialManagementPreResponseParameter::valueOf, cborRespopnse);
                default:
                    return cborRespopnse;
            }
        } else return JsonNodeFactory.instance.objectNode();
    }

    // Send a command and translate returned structure into string keys. Throws on all errors
    public static ObjectNode ctap2(byte[] cmd, CTAP2Transport transport) {
        CTAP2Command command = CTAP2Command.valueOf(cmd[0]).orElseThrow();
        return cbor2object(command, ctap2body(cmd, transport));
    }

    // Send a command and return the CBOR body of the response. Throws on all errors
    public static byte[] ctap2body(byte[] cmd, CTAP2Transport transport) {
        return ctap2body(cmd, transport, false);
    }

    // Same, logging the response in wire form if the caller prints it named anyway
    public static byte[] ctap2body(byte[] cmd, CTAP2Transport transport, boolean wire) {
        byte[] respopnse = ctap2raw(cmd, transport, wire);

        if (status(respopnse) != CTAP1_ERR_SUCCESS)
            throw new CTAPProtocolError("Command returned error: " + status(respopnse));

        return Arrays.copyOfRange(respopnse, 1, respopnse.length);
    }

    // Names of the top-level keys of a command
    static Function<Byte, Optional<? extends Enum<?>>> requestNames(CTAP2Command command) {
        return switch (command) {
            case authenticatorMakeCredential -> MakeCredentialCommandParameter::valueOf;
            case authenticatorGetAssertion -> GetAssertionCommandParameter::valueOf;
            case authenticatorClientPIN -> ClientPINCommandParameter::valueOf;
            case authenticatorCredentialManagement, authenticatorCredentialManagementPre -> CredentialManagementPreCommandParameter::valueOf;
            case authenticatorConfig -> ConfigCommandParameter::valueOf;
            default -> CBORDiag.NO_NAMES;
        };
    }

    // Names of the top-level keys of a response
    static Function<Byte, Optional<? extends Enum<?>>> responseNames(CTAP2Command command) {
        return switch (command) {
            case authenticatorGetInfo -> GetInfoResponseParameter::valueOf;
            case authenticatorMakeCredential -> MakeCredentialResponseParameter::valueOf;
            case authenticatorGetAssertion -> GetAssertionResponseParameter::valueOf;
            case authenticatorClientPIN -> ClientPINResponseParameter::valueOf;
            case authenticatorCredentialManagement, authenticatorCredentialManagementPre -> CredentialManagementPreResponseParameter::valueOf;
            default -> CBORDiag.NO_NAMES;
        };
    }

    // Response key names for the log; none for wire form
    static Function<Byte, Optional<? extends Enum<?>>> logNames(CTAP2Command command, boolean wire) {
        return wire ? CBORDiag.NO_NAMES : responseNames(command);
    }

    // Nice logger for CTAP2 commands and responses
    public static byte[] ctap2raw(byte[] cmd, CTAP2Transport transport) {
        return ctap2raw(cmd, transport, false);
    }

    // Same, with the response body logged in wire form if wire is set
    public static byte[] ctap2raw(byte[] cmd, CTAP2Transport transport, boolean wire) {
        try {
            CTAP2Command command = CTAP2Command.valueOf(cmd[0]).orElseThrow(() -> new IllegalArgumentException("Unknown command " + cmd[0]));

            if (protocolDebug != null)
                protocolDebug.println(">> " + command.name());
            if (cmd.length > 1 && protocolDebug != null)
                protocolDebug.println(CBORDiag.diag(Arrays.copyOfRange(cmd, 1, cmd.length), requestNames(command)));
            byte[] response = transport.transmitCBOR(cmd);
            CTAP2Error err = valueOf(response[0]).orElseThrow(() -> new CTAPProtocolError("Unknown status " + response[0]));
            if (protocolDebug != null)
                protocolDebug.println("<< " + err.name());
            byte[] cbor = Arrays.copyOfRange(response, 1, response.length);
            if (err == CTAP1_ERR_SUCCESS && cbor.length > 0 && protocolDebug != null)
                protocolDebug.println(CBORDiag.diag(cbor, logNames(command, wire)));
            return response;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }


    public static List<FIDOCredential> listCredentials(CTAP2Transport transport, CTAP2Command command, PinUvAuth pinProtocol, byte[] pinToken) throws IOException {
        CredentialManagementCommand cmd = CredentialManagementCommand.getCredsMetadata().withCommand(command).withPinProtocol(pinProtocol.number()).withPinToken(pinToken);
        ObjectNode response = ctap2(cmd.build(), transport);
        int inUse = response.get("existingResidentCredentialsCount").asInt();
        int maxAvail = response.get("maxPossibleRemainingResidentCredentialsCount").asInt();

        List<FIDOCredential> credentials = new ArrayList<>();

        // RP enumeration of an empty authenticator is an error
        if (inUse == 0) {
            return credentials;
        }

        // List RP-s
        Map<String, byte[]> rpList = new LinkedHashMap<>();
        cmd = CredentialManagementCommand.getRPs().withCommand(command).withPinProtocol(pinProtocol.number()).withPinToken(pinToken);
        response = ctap2(cmd.build(), transport);
        int rp_count = response.get(CredentialManagementPreResponseParameter.totalRPs.name()).asInt();
        while (rp_count > 0) {
            String rpId = response.get(CredentialManagementPreResponseParameter.rp.name()).get("id").asString();
            byte[] hash = response.get(CredentialManagementPreResponseParameter.rpIDHash.name()).binaryValue();
            rpList.put(rpId, hash);
            rp_count--;
            if (rp_count > 0)
                response = ctap2(CredentialManagementCommand.getNextRP().withCommand(command).build(), transport);
        }

        // Loop rp, getting credentials
        for (Map.Entry<String, byte[]> rpListEntry : rpList.entrySet()) {
            credentials.addAll(credentials(command, transport, pinProtocol, pinToken, rpListEntry.getKey(), rpListEntry.getValue()));
        }
        // list credentials
        if (inUse != credentials.size()) {
            logger.warn("Credential count mismatch, {} found, {} reported.", credentials.size(), inUse);
        }
        logger.info("Found {} credential(s), {} slots remaining", credentials.size(), maxAvail);
        return credentials;
    }

    // Discoverable credentials of one RP, empty if it has none. Unlike the full listing, this
    // also works with a PIN token that is bound to the RP ID.
    public static List<FIDOCredential> listCredentials(CTAP2Transport transport, CTAP2Command command, PinUvAuth pinProtocol, byte[] pinToken, String rpId) throws IOException {
        return credentials(command, transport, pinProtocol, pinToken, rpId, PINProtocols.sha256(rpId.getBytes(StandardCharsets.UTF_8)));
    }

    private static List<FIDOCredential> credentials(CTAP2Command command, CTAP2Transport transport, PinUvAuth pinProtocol, byte[] pinToken, String rpId, byte[] rpIdHash) throws IOException {
        List<FIDOCredential> credentials = new ArrayList<>();
        byte[] cmd = CredentialManagementCommand.getCredentials(rpIdHash).withCommand(command).withPinProtocol(pinProtocol.number()).withPinToken(pinToken).build();
        byte[] raw = ctap2raw(cmd, transport);
        if (status(raw) == CTAP2Error.CTAP2_ERR_NO_CREDENTIALS)
            return credentials;
        if (status(raw) != CTAP1_ERR_SUCCESS)
            throw new CTAPProtocolError("Command returned error: " + status(raw));
        ObjectNode response = cbor2object(command, Arrays.copyOfRange(raw, 1, raw.length));
        int cred_count = response.get(CredentialManagementPreResponseParameter.totalCredentials.name()).asInt();
        while (cred_count > 0) {
            String userName = response.get(CredentialManagementPreResponseParameter.user.name()).get("name").asString();
            byte[] userId = response.get(CredentialManagementPreResponseParameter.user.name()).get("id").binaryValue();
            byte[] credentialID = response.get(CredentialManagementPreResponseParameter.credentialID.name()).get("id").binaryValue();
            COSEPublicKey publicKey = COSEPublicKey.fromParsedNode(response.get(CredentialManagementPreResponseParameter.publicKey.name()));
            Map<String, Object> options = new HashMap<>();
            if (response.has(CredentialManagementPreResponseParameter.credProtect.name())) {
                options.put(CredentialManagementPreResponseParameter.credProtect.name(), response.get(CredentialManagementPreResponseParameter.credProtect.name()).asInt());
            }

            credentials.add(new FIDOCredential(userName, userId, rpId, rpIdHash, credentialID, publicKey, options));

            cred_count--;
            if (cred_count > 0)
                response = ctap2(CredentialManagementCommand.getNextCredential().withCommand(command).build(), transport);
        }
        return credentials;
    }
}
