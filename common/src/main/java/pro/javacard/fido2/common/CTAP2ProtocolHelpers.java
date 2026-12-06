package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.CTAP2Error;
import pro.javacard.fido2.common.enums.ClientPINCommandParameter;
import pro.javacard.fido2.common.enums.ClientPINResponseParameter;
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

    public static <V extends Enum> ObjectNode printifyObject(Function<Byte, Optional<V>> table, ObjectNode obj) {
        return (ObjectNode) CTAP2ProtocolHelpers.hexify(translateKeys(table, obj));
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

        byte[] respopnse = ctap2raw(cmd, transport);

        if (status(respopnse) != CTAP1_ERR_SUCCESS)
            throw new CTAPProtocolError("Command returned error: " + status(respopnse));

        return cbor2object(command, Arrays.copyOfRange(respopnse, 1, respopnse.length));

    }

    // Nice logger for CTAP2 commands and responses
    public static byte[] ctap2raw(byte[] cmd, CTAP2Transport transport) {
        try {
            CTAP2Command command = CTAP2Command.valueOf(cmd[0]).orElseThrow(() -> new IllegalArgumentException("Unknown command " + cmd[0]));

            if (protocolDebug != null)
                protocolDebug.println(">> " + command.name());
            if (cmd.length > 1 && protocolDebug != null) {
                // Translate integers to names
                byte[] cbor = Arrays.copyOfRange(cmd, 1, cmd.length);
                ObjectNode stringifiedCommand;
                ObjectNode parsedCommand = (ObjectNode) cborMapper.readTree(cbor);

                switch (command) {
                    case authenticatorMakeCredential:
                        stringifiedCommand = printifyObject(MakeCredentialCommandParameter::valueOf, parsedCommand);
                        break;
                    case authenticatorGetAssertion:
                        stringifiedCommand = printifyObject(GetAssertionCommandParameter::valueOf, parsedCommand);
                        break;
                    case authenticatorClientPIN:
                        stringifiedCommand = printifyObject(ClientPINCommandParameter::valueOf, parsedCommand);
                        break;
                    case authenticatorCredentialManagementPre:
                        stringifiedCommand = printifyObject(CredentialManagementPreCommandParameter::valueOf, parsedCommand);
                        break;
                    default:
                        stringifiedCommand = (ObjectNode) hexify(parsedCommand);
                }
                ObjectNode cborNode = (ObjectNode) hexify(cborMapper.readTree(cbor));
                protocolDebug.println(pretty.writeValueAsString(stringifiedCommand));
            }
            byte[] response = transport.transmitCBOR(cmd);
            CTAP2Error err = valueOf(response[0]).orElseThrow(() -> new CTAPProtocolError("Unknown status " + response[0]));
            if (protocolDebug != null)
                protocolDebug.println("<< " + err.name());
            byte[] cbor = Arrays.copyOfRange(response, 1, response.length);
            if (err == CTAP1_ERR_SUCCESS && cbor.length > 0 && protocolDebug != null) {
                ObjectNode cborRespopnse = (ObjectNode) cborMapper.readTree(cbor);
                ObjectNode stringifiedResponse;
                switch (command) {
                    case authenticatorGetInfo:
                        stringifiedResponse = printifyObject(GetInfoResponseParameter::valueOf, cborRespopnse);
                        break;
                    case authenticatorMakeCredential:
                        stringifiedResponse = printifyObject(MakeCredentialResponseParameter::valueOf, cborRespopnse);
                        break;
                    case authenticatorGetAssertion:
                        stringifiedResponse = printifyObject(GetAssertionResponseParameter::valueOf, cborRespopnse);
                        break;
                    case authenticatorClientPIN:
                        stringifiedResponse = printifyObject(ClientPINResponseParameter::valueOf, cborRespopnse);
                        break;
                    case authenticatorCredentialManagementPre:
                        stringifiedResponse = printifyObject(CredentialManagementPreResponseParameter::valueOf, cborRespopnse);
                        break;
                    default:
                        stringifiedResponse = (ObjectNode) hexify(cborRespopnse);
                }
                protocolDebug.println(pretty.writeValueAsString(stringifiedResponse));
            }
            return response;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }


    public static List<FIDOCredential> listCredentials(ObjectNode deviceInfo, CTAP2Transport transport, byte[] pinToken) throws IOException {
        // This is FIDO_2_1_PRE feature/implementation
        List<String> versions = Arrays.asList(mapper.treeToValue(deviceInfo.get("versions"), String[].class));
        if (!deviceInfo.get("options").has("credentialMgmtPreview") && !versions.contains("FIDO_2_1_PRE")) {
            throw new CTAPProtocolError("No FIDO_2_1_PRE version and credentialMgmtPreview option!");
        }
        CredentialManagementCommand cmd = CredentialManagementCommand.getCredsMetadata().withPinToken(pinToken);
        ObjectNode response = ctap2(cmd.build(), transport);
        int inUse = response.get("existingResidentCredentialsCount").asInt();
        int maxAvail = response.get("maxPossibleRemainingResidentCredentialsCount").asInt();

        List<FIDOCredential> credentials = new ArrayList<>();

        // List RP-s
        Map<String, byte[]> rpList = new LinkedHashMap<>();
        cmd = CredentialManagementCommand.getRPs().withPinToken(pinToken);
        response = ctap2(cmd.build(), transport);
        int rp_count = response.get(CredentialManagementPreResponseParameter.totalRPs.name()).asInt();
        while (rp_count > 0) {
            String rpId = response.get(CredentialManagementPreResponseParameter.rp.name()).get("id").asString();
            byte[] hash = response.get(CredentialManagementPreResponseParameter.rpIDHash.name()).binaryValue();
            rpList.put(rpId, hash);
            rp_count--;
            if (rp_count > 0)
                response = ctap2(CredentialManagementCommand.getNextRP().build(), transport);
        }

        // Loop rp, getting credentials
        for (Map.Entry<String, byte[]> rpListEntry : rpList.entrySet()) {
            cmd = CredentialManagementCommand.getCredentials(rpListEntry.getValue()).withPinToken(pinToken);
            response = ctap2(cmd.build(), transport);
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

                credentials.add(new FIDOCredential(userName, userId, rpListEntry.getKey(), rpListEntry.getValue(), credentialID, publicKey, options));

                cred_count--;
                if (cred_count > 0)
                    response = ctap2(CredentialManagementCommand.getNextCredential().build(), transport);
            }
        }
        // list credentials
        if (inUse != credentials.size()) {
            logger.warn("Credential count mismatch, {} found, {} reported.", credentials.size(), inUse);
        }
        logger.info("Found {} credential(s), {} slots remaining", credentials.size(), maxAvail);
        return credentials;
    }
}
