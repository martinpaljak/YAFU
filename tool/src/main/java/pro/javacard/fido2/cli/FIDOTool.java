// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.cli;

import pro.javacard.fido2.common.enums.CTAP2Command;
import pro.javacard.fido2.common.enums.ClientPINPermission;
import pro.javacard.fido2.common.enums.GetAssertionResponseParameter;
import pro.javacard.fido2.common.enums.GetInfoResponseParameter;
import pro.javacard.fido2.common.enums.MakeCredentialResponseParameter;
import apdu4j.core.ResponseAPDU;
import tools.jackson.core.json.JsonReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.dataformat.yaml.YAMLFactory;
import tools.jackson.dataformat.yaml.YAMLGenerator;
import com.sun.jna.Platform;
import joptsimple.OptionSet;
import org.bouncycastle.util.encoders.DecoderException;
import org.bouncycastle.util.encoders.Hex;
import org.hid4java.HidDevice;
import pro.javacard.fido2.common.*;
import pro.javacard.fido2.transports.ISO7816Transport;
import pro.javacard.fido2.transports.NFCTransport;
import pro.javacard.fido2.transports.TCPTransport;
import pro.javacard.fido2.transports.USBTransport;
import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.openssh.SecurityKeyFile;

import javax.security.auth.callback.*;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.util.*;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static pro.javacard.fido2.common.CTAP2ProtocolHelpers.*;

import static pro.javacard.fido2.common.PINProtocols.*;

public final class FIDOTool extends CommandLineInterface {
    static final long TIMEOUT = 15;

    static CallbackHandler handler; // We initialize this after logging options

    static void setupLogging(OptionSet args) {
        // Set up slf4j simple in a way that pleases us. NB! No logging before this call
        System.setProperty("org.slf4j.simpleLogger.showThreadName", "false");
        System.setProperty("org.slf4j.simpleLogger.levelInBrackets", "true");
        System.setProperty("org.slf4j.simpleLogger.showShortLogName", "true");
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "warn");

        if (args.has(OPT_VERBOSE)) {
            System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "info");
        }
        if (args.has(OPT_DEBUG)) {
            System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "debug");
            System.setProperty("org.slf4j.simpleLogger.showDateTime", "true");
            System.setProperty("org.slf4j.simpleLogger.dateTimeFormat", "HH:mm:ss:SSS");
        }

        if (args.has(OPT_DEBUG) && System.getenv().containsKey("CTAP2_TRACE")) {
            System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "trace");
        }
    }

    static OptionSet options = null;

    static boolean useU2F(CTAP2Transport transport, OptionSet options) {
        return options.has(OPT_U2F) || !transport.getMetadata().getTransportVersions().contains(CTAPVersion.FIDO_2_0);
    }

    static Optional<String> logAndUseEnvironment(CallbackHandler handler, String env) {
        return Optional.ofNullable(System.getenv(env)).map(s -> {
            try {
                TextOutputCallback toc = new TextOutputCallback(TextOutputCallback.INFORMATION, String.format("Using $%s", env));
                handler.handle(new TextOutputCallback[]{toc});
                return s;
            } catch (UnsupportedCallbackException e) {
                throw new IllegalStateException("Invalid codebase");
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    }

    static byte[] fileOrHex(String pathOrHex) {
        Path path = Paths.get(pathOrHex);
        final String data;
        if (Files.exists(path)) {
            try {
                data = Files.readAllLines(path).get(0).trim();
                return Hex.decode(data);
            } catch (IOException e) {
                throw new IllegalArgumentException("Could not read file: " + e.getMessage(), e);
            }
        } else {
            data = pathOrHex;
        }
        try {
            return Hex.decode(data);
        } catch (DecoderException e) {
            return Base64.getUrlDecoder().decode(data);
        }
    }

    public static void main(String[] args) {
        try {
            options = parseArguments(args);
            setupLogging(options);

            handler = new CLICallbacks(); // contains logger

            final Optional<SecurityKeyFile> sshKey = options.has(OPT_SSH_SIGN) && options.has(OPT_SSH_KEY)
                    ? Optional.of(SecurityKeyFile.parse(Files.readString(options.valueOf(OPT_SSH_KEY))))
                    : Optional.empty();
            final boolean needsPIN = requiresPIN(options, sshKey);


            if (options.has(OPT_VERBOSE) || options.has(OPT_VERSION)) {
                System.out.println("# yafu " + VERSION);
                if (options.has(OPT_VERBOSE)) {
                    System.out.printf("# Running on %s %s %s", System.getProperty("os.name"), System.getProperty("os.version"), System.getProperty("os.arch"));
                    System.out.printf(", Java %s by %s%n", System.getProperty("java.version"), System.getProperty("java.vendor"));

                    List<String> env = System.getenv().entrySet().stream().filter(e -> e.getKey().startsWith("CTAP2_") || e.getKey().startsWith("FIDO_")).map(e -> String.format("$%s=%s", e.getKey(), e.getValue())).collect(Collectors.toList());
                    if (env.size() > 0)
                        System.out.println("# " + String.join(" ", env));
                    // Wrap parameters with spaces
                    List<String> argv = Arrays.stream(args).map(e -> e.contains(" ") ? String.format("'%s'", e) : e).collect(Collectors.toList());
                    System.out.println("# yafu " + String.join(" ", argv));
                }
            }

            // Debug mode always shows messages as well.
            if (options.has(OPT_VERBOSE) || options.has(OPT_DEBUG)) {
                CTAP2ProtocolHelpers.setProtocolDebug(System.out);
            }

            // FIDO devices can only be accessed if in Admin mode. Also applies to NFC devices.
            if (Platform.isWindows() && !isUserWindowsAdmin()) {
                System.err.println("This tool must be run as an Administrator!");
                exitWith(1);
            }

            KeyPair ephemeral = P256.ephemeral();
            ECPublicKey deviceKey = null;
            byte[] sharedSecret = null;
            byte[] pinToken = null;
            PinUvAuth pinProtocol = PinUvAuth.ONE;
            AuthenticatorInfo info = null;

            CTAP2Transport transport;

            // Default is USB, unless NFC given
            // USB requires parameter on Linux
            // USB without parameter lists devices
            // NFC requires parameter if more than one reader present
            // If more than one reader, NFC lists readers

            if (Arrays.stream(new Boolean[]{options.has(OPT_NFC), options.has(OPT_USB), options.has(OPT_TCP)}).filter(Boolean::booleanValue).count() > 1) {
                throw new IllegalArgumentException("Specify only one of HID device or NFC reader or TCP config");
            }

            Optional<String> readerName = options.has(OPT_TCP) ? Optional.empty() : optional(options, OPT_NFC).or(() -> logAndUseEnvironment(handler, "FIDO_NFC_DEVICE"));
            Optional<String> hidName = options.has(OPT_TCP) ? Optional.empty() : optional(options, OPT_USB).or(() -> logAndUseEnvironment(handler, "FIDO_USB_DEVICE"));

            if (options.has(OPT_NFC) || readerName.isPresent()) {
                List<String> readers = NFCTransport.list();
                final String chosenOne;
                // -N only - list readers
                if (options.has(OPT_NFC) && readerName.isEmpty() && readers.size() > 1) {
                    System.out.println("PC/SC readers:");
                    for (int i = 0; i < readers.size(); i++) {
                        System.out.printf("%d: %s%n", i + 1, readers.get(i));
                    }
                    return;
                } else if (readers.size() == 1 && readerName.isEmpty() || (readerName.isPresent() && readerName.get().equals(readers.get(0)))) {
                    // Only one reader present - use it
                    chosenOne = readers.get(0);
                } else if (readers.size() > 0 && readerName.isPresent()) {
                    String q = readerName.get().toLowerCase(Locale.ROOT);
                    // Listing number, exact name, then "search"
                    List<String> filtered = DeviceSelection.resolve(readers, q, List.of(r -> r.equalsIgnoreCase(q), r -> q.length() > 2 && r.toLowerCase().contains(q)));

                    if (filtered.size() == 0)
                        throw new IllegalArgumentException("Reader not found: " + readerName.get() + " in " + readers);
                    else if (filtered.size() > 1) {
                        throw new IllegalArgumentException("Name not unique: " + readerName.get());
                    }
                    chosenOne = filtered.get(0);
                } else {
                    throw new IllegalArgumentException("No PC/SC readers available!");
                }
                transport = NFCTransport.getInstance(chosenOne);
            } else if (options.has(OPT_TCP)) {
                String[] elements = options.valueOf(OPT_TCP).split(":");
                if (elements.length != 2)
                    throw new IllegalArgumentException("Specify host:port");
                transport = TCPTransport.getInstance(elements[0], Integer.parseInt(elements[1]));
            } else {
                List<HidDevice> devices = USBTransport.list();
                final HidDevice chosenOne;
                // -U without parameter - list devices
                if (options.has(OPT_USB) && !options.hasArgument(OPT_USB)) {
                    // List HID devices
                    System.out.println("USB HID devices:");
                    for (int i = 0; i < devices.size(); i++) {
                        HidDevice device = devices.get(i);
                        // List is filtered for valid devices, we can probe for more information
                        USBTransport probe = USBTransport.getInstance(device, handler);
                        System.out.printf("%d: %s %s by %s%n", i + 1, device.getPath(), probe.getMetadata(), device.getManufacturer());
                    }
                    chosenOne = null; // compiler sugar
                    exitWith(0);
                } else if (devices.size() == 1 && hidName.isEmpty()) {
                    // DWIM: Just one device in device list - use it
                    chosenOne = devices.get(0);
                } else if (hidName.isPresent() || devices.size() > 1) {
                    List<HidDevice> filtered = hidName.map(parameter -> {
                        String q = parameter.toLowerCase(Locale.ROOT);
                        Predicate<HidDevice> exact = device -> {
                            if (device.getPath().equalsIgnoreCase(q)) {
                                return true;
                            } else if (device.getProduct() != null && device.getProduct().equalsIgnoreCase(q)) {
                                return true;
                            } else if (String.format("%04x:%04x", device.getVendorId(), device.getProductId()).equalsIgnoreCase(q)) {
                                return true;
                            } else if (String.format("0x%04x:0x%04x", device.getVendorId(), device.getProductId()).equalsIgnoreCase(q)) {
                                return true;
                            } else
                                return false;
                        };
                        // Look for partial match in name
                        Predicate<HidDevice> partial = device -> device.getProduct() != null && device.getProduct().toLowerCase(Locale.ROOT).contains(q);
                        return DeviceSelection.resolve(devices, q, List.of(exact, partial));
                    }).orElse(devices);
                    if (filtered.size() == 0) {
                        throw new IllegalArgumentException("Device not found: " + hidName.get());
                    } else if (filtered.size() == 1) {
                        chosenOne = filtered.get(0);
                    } else
                        chosenOne = touchPick(filtered).orElseThrow(() -> hidName.isPresent() ? new IllegalArgumentException("Device identifier not unique: " + hidName.get()) : needUSB());
                } else {
                    throw needUSB();
                }
                if (options.has(OPT_VERBOSE) && chosenOne != null) {
                    System.out.printf("# Using device: %s%n", chosenOne.getProduct());
                }
                transport = USBTransport.getInstance(chosenOne, handler);
            }

            // Everything below talks to an authenticator
            try {
                if (options.has(OPT_SHORT)) {
                    if (transport instanceof ISO7816Transport) {
                        ((ISO7816Transport) transport).setExtendedMode(false);
                    } else {
                        System.err.printf("Short APDU mode not applicable to %s%n", transport.getClass().getSimpleName());
                    }
                }

                if (options.has(OPT_WINK)) {
                    transport.wink();
                }

                TransportMetadata metadata = transport.getMetadata();

                if (options.has(OPT_GET_INFO) || needsPIN || noAction(options)) {
                    if (options.has(OPT_GET_INFO) || noAction(options)) {
                        //byte[] GET_VERSION = Hex.decode("00030000000000");
                        //byte[] response = transport.transmitCTAP1(GET_VERSION);
                        //ResponseAPDU resp = new ResponseAPDU(response);
                        //System.out.println("GET_VERSION: " + new String(resp.getData(), StandardCharsets.UTF_8));
                        System.out.println(metadata);
                    }

                }
                // Always fetch device info
                if (metadata.getTransportVersions().contains(CTAPVersion.FIDO_2_0)) {
                    byte[] cmd = ctap2command(CTAP2Command.authenticatorGetInfo, new byte[0]);
                    byte[] response = ctap2body(cmd, transport, options.has(OPT_GET_INFO));
                    info = AuthenticatorInfo.of(cbor2object(CTAP2Command.authenticatorGetInfo, response));
                    // But only show it when explicitly asked
                    if (options.has(OPT_GET_INFO)) {
                        System.out.println(CBORDiag.diag(response, GetInfoResponseParameter::valueOf));
                    }
                }

                // Refuse authenticatorConfig before asking for a PIN
                var config = configCommand(options);
                if (config.isPresent()) {
                    var sub = config.get().sub();
                    if (info == null || useU2F(transport, options) || !ConfigCommand.supported(info, sub)) {
                        System.err.println("Authenticator does not support authenticatorConfig " + sub.name());
                        exitWith(1);
                    }
                    if (PinUvAuth.preferred(info).isEmpty() || info.option("clientPin").isEmpty()) {
                        System.err.println(sub.name() + " needs a PIN token with the acfg permission, which the authenticator does not offer (no " + PinUvAuth.TOKEN_OPTION + ")");
                        exitWith(1);
                    }
                }

                // Deal with PIN.
                if (info != null && info.option("clientPin").isPresent() && !useU2F(transport, options)) {
                    if (options.has(OPT_PIN) || needsPIN) {
                        // Get key agreement key
                        ObjectNode response = ctap2(ClientPINCommand.getKeyAgreementV1().build(), transport);
                        deviceKey = P256.node2pubkey(response.get("keyAgreement"));
                        sharedSecret = shared_secret(deviceKey, ephemeral);
                    }
                    if (!info.option("clientPin").get()) {
                        if (options.has(OPT_PIN)) {
                            ctap2(CTAP2Commands.make_setPIN(getPIN(options), deviceKey, P256.ephemeral()), transport);
                            System.out.println("PIN code set");
                            exitWith(0);
                        } else {
                            System.err.println("PIN code not set! Set it by specifying PIN value or -p");
                            exitWith(1);
                        }
                    }
                }

                // get PIN token
                if (!useU2F(transport, options) && (needsPIN || options.has(OPT_PIN)) && (info != null && info.option("clientPin").orElse(false))) {
                    // Permissions with the device's protocol on 2.1 devices, legacy getPINToken on protocol 1 otherwise
                    var scope = tokenScope(options, sshKey);
                    var modern = scope.permissions() == 0 ? Optional.<PinUvAuth>empty() : PinUvAuth.preferred(info);
                    if (modern.isPresent()) {
                        pinProtocol = modern.get();
                        // Own key agreement, so that sharedSecret stays protocol 1 for hmac-secret and changePIN
                        var key = P256.node2pubkey(ctap2(ClientPINCommand.getKeyAgreement(pinProtocol).build(), transport).get("keyAgreement"));
                        ObjectNode token = ctap2(CTAP2Commands.make_getPinUvAuthToken(pinProtocol, getPIN(options), key, ephemeral, scope.permissions(), scope.rpId()), transport);
                        pinToken = pinProtocol.decrypt(pinProtocol.shared_secret(key, ephemeral), token.get("pinToken").binaryValue());
                    } else {
                        ObjectNode token = ctap2(CTAP2Commands.make_getPinToken(getPIN(options), deviceKey, ephemeral), transport);
                        pinToken = PINProtocols.aes256_decrypt(sharedSecret, token.get("pinToken").binaryValue());
                    }
                }

                if (options.has(OPT_RESET)) {
                    if (useU2F(transport, options)) {
                        System.err.println("U2F devices can not be reset");
                        exitWith(1);
                    } else {
                        ctap2(ctap2command(CTAP2Command.authenticatorReset, new byte[0]), transport);
                    }
                } else if (options.has(OPT_CHANGE_PIN)) {
                    ctap2(CTAP2Commands.make_changePIN(options.valueOf(OPT_PIN), options.valueOf(OPT_CHANGE_PIN), deviceKey, ephemeral), transport);
                } else if (options.has(OPT_LIST_CREDENTIALS)) {
                    List<FIDOCredential> credentials = CTAP2ProtocolHelpers.listCredentials(transport, CredentialManagementCommand.command(info), pinProtocol, pinToken);
                    OptionalInt maxnamelen = credentials.stream().mapToInt(e -> (e.getUsername() + "@" + e.getRpId()).length()).max();
                    if (maxnamelen.isPresent()) {
                        String format1 = String.format("%%-%ds%%s%%n", maxnamelen.getAsInt() + 3);
                        for (FIDOCredential credential : credentials) {
                            System.out.printf(format1, credential.toString(), Hex.toHexString(credential.getCredentialID()));
                            if (options.has(OPT_VERBOSE)) {
                                System.out.println(padLeft(maxnamelen.getAsInt() + 3, credential.getPublicKey().toString()));
                            }
                        }
                    }
                } else if (options.has(OPT_DELETE)) {
                    for (String param : options.valuesOf(OPT_DELETE)) {
                        final byte[] credential;
                        if (param.contains("@")) {
                            String[] elements = param.split("@");
                            if (elements.length != 2)
                                throw new IllegalArgumentException("Specify user@   domain");
                            List<FIDOCredential> credentials = CTAP2ProtocolHelpers.listCredentials(transport, CredentialManagementCommand.command(info), pinProtocol, pinToken);
                            credentials = credentials.stream().filter(c -> Objects.equals(c.getRpId(), elements[1]) && c.getUsername().equals(elements[0])).collect(Collectors.toList());
                            if (credentials.size() == 0) {
                                System.err.println("Credential not found: " + param);
                                exitWith(1);
                                throw new IllegalStateException("Not reached, but IDE sugar");
                            } else if (credentials.size() > 1) {
                                System.err.println("More than one credential found:");
                                credentials.forEach(e -> System.err.printf("%s@%s (%s)%n", e.getUsername(), e.getRpId(), Hex.toHexString(e.getCredentialID())));
                                exitWith(1);
                                throw new IllegalStateException("Not reached, but IDE sugar");
                            } else {
                                credential = credentials.get(0).getCredentialID();
                            }
                        } else {
                            credential = Hex.decode(param);
                        }
                        CredentialManagementCommand cmd = CredentialManagementCommand.deleteCredential(credential).withCommand(CredentialManagementCommand.command(info)).withPinProtocol(pinProtocol.number()).withPinToken(pinToken);
                        CTAP2ProtocolHelpers.ctap2(cmd.build(), transport);
                        System.out.printf("Credential %s deleted%n", Hex.toHexString(credential));
                    }
                } else if (config.isPresent()) {
                    var cmd = config.get();
                    // State before the toggle, from the getInfo fetched above
                    var alwaysUv = info.option(ConfigCommand.ALWAYS_UV_OPTION).orElse(false);
                    ctap2(cmd.withPinProtocol(pinProtocol.number()).withPinToken(pinToken).build(), transport);
                    System.out.println(switch (cmd.sub()) {
                        case enableEnterpriseAttestation -> "Enterprise attestation enabled";
                        case toggleAlwaysUv -> "alwaysUv turned " + (alwaysUv ? "off" : "on");
                        case setMinPINLength -> "Minimum PIN length set to " + options.valueOf(OPT_MIN_PIN_LENGTH);
                        case vendorPrototype -> "vendorPrototype sent";
                    });
                } else if (options.has(OPT_REGISTER)) {
                    MakeCredentialCommand makeCredentialCommand = new MakeCredentialCommand();

                    byte[] clientDataHash = optional(options, OPT_CLIENTDATAHASH).map(Hex::decode).orElse(CryptoUtils.random(32));
                    makeCredentialCommand.withClientDataHash(clientDataHash);


                    String[] components = options.valueOf(OPT_REGISTER).split("@");
                    if (components.length != 2)
                        throw new IllegalArgumentException("Invalid format for " + options.valueOf(OPT_REGISTER));
                    makeCredentialCommand.withUserName(components[0]);
                    makeCredentialCommand.withDomainName(components[1]);

                    if (!useU2F(transport, options)) {
                        byte[] uid = optional(options, OPT_UID).map(FIDOTool::fileOrHex).orElse(PINProtocols.sha256(components[0].getBytes(StandardCharsets.UTF_8)));
                        makeCredentialCommand.withUserID(uid);
                    }
                    if (!useU2F(transport, options)) {
                        if (options.has(OPT_EA))
                            makeCredentialCommand.withEnterpriseAttestation(options.valueOf(OPT_EA));
                        if (options.has(OPT_RK))
                            makeCredentialCommand.withOption("rk");
                        if (options.has(OPT_NO_UP))
                            makeCredentialCommand.withOption("up", false);

                        if (options.has(OPT_HMAC_SECRET))
                            makeCredentialCommand.withExtension(new CTAP2Extension.HMACSecret());

                        if (options.has(OPT_PROTECT))
                            makeCredentialCommand.withExtension(new CTAP2Extension.CredProtect(options.valueOf(OPT_PROTECT).byteValue()));

                        if (options.has(OPT_PIN)) {
                            makeCredentialCommand.withPinAuth(pinProtocol.authenticate(pinToken, clientDataHash)).withPinProtocol(pinProtocol.number());
                        }

                        makeCredentialCommand.withAlgorithm(algorithm(options).v);
                    }

                    final byte[] cbor;

                    if (useU2F(transport, options)) {
                        // Send to device a mapped version
                        byte[] command = U2FRegister.toRegisterCommand(makeCredentialCommand);
                        byte[] u2f = U2FProtocolHelpers.presenceOrTimeout(transport, command, TIMEOUT, new CLICallbacks());
                        u2f = U2FProtocolHelpers.checkSuccess(u2f);
                        cbor = U2FRegister.toCBOR(makeCredentialCommand, u2f);
                    } else {
                        // Construct command
                        byte[] cmd = makeCredentialCommand.build();

                        // Send to device
                        cbor = CTAP2ProtocolHelpers.ctap2body(cmd, transport, true);
                    }
                    final ObjectNode resp = CTAP2ProtocolHelpers.cbor2object(CTAP2Command.authenticatorMakeCredential, cbor);

                    System.out.println("Registration: \n" + CBORDiag.diag(cbor, MakeCredentialResponseParameter::valueOf));

                    AuthenticatorData authenticatorData = AuthenticatorData.fromBytes(resp.get("authData").binaryValue());

                    if (options.has(OPT_CREDENTIAL)) {
                        Path credpath = Paths.get(options.valueOf(OPT_CREDENTIAL));
                        Files.writeString(credpath, Hex.toHexString(authenticatorData.getAttestation().getCredentialID()));
                    }
                    if (options.has(OPT_PUBKEY)) {
                        Path keypath = Paths.get(options.valueOf(OPT_PUBKEY));
                        Files.writeString(keypath, Hex.toHexString(COSEPublicKey.pubkey2bytes(authenticatorData.getAttestation().getPublicKey())));
                    }

                    if (options.has(OPT_SSH_KEY)) {
                        SSHPublicKey key = SSHSigning.identity(authenticatorData.getAttestation().getPublicKey(), components[1]);
                        int flags = SecurityKeyFile.PRESENCE_REQUIRED | (options.has(OPT_UV) ? SecurityKeyFile.VERIFICATION_REQUIRED : 0);
                        SecurityKeyFile file = new SecurityKeyFile(key, (byte) flags, authenticatorData.getAttestation().getCredentialID(), options.valueOf(OPT_REGISTER));
                        Path keypath = options.valueOf(OPT_SSH_KEY);
                        Files.writeString(keypath, file.toArmored());
                        if (keypath.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                            // ssh refuses a key file that others can read
                            Files.setPosixFilePermissions(keypath, PosixFilePermissions.fromString("rw-------"));
                        }
                        Files.writeString(keypath.resolveSibling(keypath.getFileName() + ".pub"), key.withComment(file.comment()).asString() + "\n");
                    }

                    System.out.println("Authenticator data: \n" + pretty(authenticatorData.toJSON()));
                    // TODO: verify attestation
                    AttestationVerifier.dumpAttestation(makeCredentialCommand, resp);
                    // If not U2F
                    if (!isZero(authenticatorData.getAttestation().getAAGUID())) {
                        System.out.println("Used device:   " + authenticatorData.getAttestation().getAAGUID());
                    }
                    System.out.println("Credential ID: " + Hex.toHexString(authenticatorData.getAttestation().getCredentialID()));
                    System.out.println("Public key:    " + Hex.toHexString(COSEPublicKey.pubkey2bytes(authenticatorData.getAttestation().getPublicKey())));

                } else if (options.has(OPT_SSH_SIGN)) {
                    if (useU2F(transport, options)) {
                        System.err.println("SSH signatures need a FIDO2 authenticator");
                        exitWith(1);
                    }
                    final SSHPublicKey identity;
                    final byte[] credential;
                    if (sshKey.isPresent()) {
                        identity = sshKey.get().key();
                        credential = sshKey.get().handle();
                    } else {
                        String application = options.valueOf(OPT_SSH_APPLICATION);
                        if (pinToken == null) {
                            System.err.println("Finding a discoverable credential needs a PIN. Set one, or use " + OPT_SSH_KEY);
                            exitWith(1);
                        }
                        List<FIDOCredential> credentials = CTAP2ProtocolHelpers.listCredentials(transport, CredentialManagementCommand.command(info), pinProtocol, pinToken, application);
                        if (options.has(OPT_CREDENTIAL)) {
                            byte[] wanted = fileOrHex(options.valueOf(OPT_CREDENTIAL));
                            credentials = credentials.stream().filter(c -> Arrays.equals(c.getCredentialID(), wanted)).collect(Collectors.toList());
                        }
                        if (credentials.size() != 1) {
                            System.err.println(credentials.isEmpty() ? "No discoverable credential for " + application : "More than one credential for " + application + ", choose with " + OPT_CREDENTIAL + ":");
                            credentials.forEach(e -> System.err.printf("%s (%s)%n", e, Hex.toHexString(e.getCredentialID())));
                            exitWith(1);
                        }
                        identity = SSHSigning.identity(credentials.get(0).getPublicKey().getPublicKey(), application);
                        credential = credentials.get(0).getCredentialID();
                    }
                    Path message = options.valueOf(OPT_SSH_SIGN);
                    Path sigpath = message.resolveSibling(message.getFileName() + ".sig");
                    var authenticator = SSHSigning.authenticator(transport, identity, credential, pinProtocol, pinToken);
                    try (var in = Files.newInputStream(message)) {
                        var sig = SSHSigning.sign(identity, authenticator, optional(options, OPT_SSH_WEBAUTHN), options.valueOf(OPT_SSH_NAMESPACE), in);
                        Files.writeString(sigpath, sig.toArmored());
                    }
                    System.out.println("Public key: " + identity.asString());
                    System.out.println("Signature:  " + sigpath);
                } else if (options.has(OPT_AUTHENTICATE)) {
                    GetAssertionCommand getAssertionCommand = new GetAssertionCommand();

                    byte[] clientDataHash = optional(options, OPT_CLIENTDATAHASH).map(Hex::decode).orElse(CryptoUtils.random(32));
                    getAssertionCommand.withClientDataHash(clientDataHash);

                    if (options.has(OPT_HMAC_SECRET)) {
                        if (!options.hasArgument(OPT_HMAC_SECRET)) {
                            throw new IllegalArgumentException("Need hmac secret argument!");
                        }

                        // FIXME: should make it so as to never be null
                        if (deviceKey == null || sharedSecret == null) {
                            ObjectNode cardKeyResponse = ctap2(ClientPINCommand.getKeyAgreementV1().build(), transport);
                            deviceKey = P256.node2pubkey(cardKeyResponse.get("keyAgreement"));
                            sharedSecret = shared_secret(deviceKey, ephemeral);
                        }

                        // AES256-CBC(sharedSecret, IV=0, newPin)
                        byte[] saltEnc = aes256_encrypt(sharedSecret, fileOrHex(options.valueOf(OPT_HMAC_SECRET)));

                        // LEFT(HMAC-SHA-256(sharedSecret, saltEnc), 16).
                        byte[] saltAuth = left16(hmac_sha256(sharedSecret, saltEnc));

                        CTAP2Extension.HMACSecret hmacSecret = new CTAP2Extension.HMACSecret((ECPublicKey) ephemeral.getPublic(), saltEnc, saltAuth);
                        getAssertionCommand.withExtension(hmacSecret);
                    }


                    String q = options.valueOf(OPT_AUTHENTICATE);
                    if (q.contains("@")) {
                        // Use domain from name@domain
                        String[] elements = q.split("@");
                        if (elements.length != 2) {
                            throw new IllegalArgumentException("Invalid formation: " + q);
                        }
                        getAssertionCommand.withDomain(elements[1]);
                    } else if (q.contains(".")) {
                        // Plain domain
                        getAssertionCommand.withDomain(q);
                    }


                    if (options.has(OPT_CREDENTIAL)) {
                        for (String cred : options.valuesOf(OPT_CREDENTIAL)) {
                            getAssertionCommand.withAllowed(fileOrHex(cred));
                        }
                    }

                    // Require UP unless explicitly asked for the opposite
                    getAssertionCommand.withOption("up", !options.has(OPT_NO_UP));

                    if (options.has(OPT_UV)) {
                        getAssertionCommand.withOption("uv", true);
                    }

                    if (options.has(OPT_PIN))
                        getAssertionCommand.withPinAuth(pinProtocol.authenticate(pinToken, clientDataHash)).withPinProtocol(pinProtocol.number());


                    final ObjectNode resp;
                    // If explicitly asking for U2F or if not FIDO2
                    if (useU2F(transport, options)) {
                        // Send to device a mapped version
                        byte[] command = U2FAuthenticate.toAuthenticateCommand(getAssertionCommand);
                        byte[] u2f = U2FProtocolHelpers.presenceOrTimeout(transport, command, TIMEOUT, new CLICallbacks());
                        ResponseAPDU response = new ResponseAPDU(u2f);
                        if (response.getSW() == ISO7816.SW_WRONG_DATA) {
                            System.err.println("Invalid credentialID!");
                            exitWith(3);
                        }
                        u2f = U2FProtocolHelpers.checkSuccess(u2f);
                        byte[] cbor = U2FAuthenticate.toCBOR(getAssertionCommand, u2f);
                        resp = CTAP2ProtocolHelpers.cbor2object(CTAP2Command.authenticatorGetAssertion, cbor);
                    } else {
                        // Construct command
                        byte[] cmd = getAssertionCommand.build();
                        // Send to device
                        resp = ctap2(cmd, transport);
                    }

                    byte[] authData = resp.get("authData").binaryValue();
                    byte[] signature = resp.get(GetAssertionResponseParameter.signature.name()).binaryValue();

                    AuthenticatorData authenticatorData = AuthenticatorData.fromBytes(authData);
                    System.out.println("Authenticator data: \n" + pretty(hexify(authenticatorData.toJSON())));

                    // Verify assertion, if pubkey given
                    if (options.has(OPT_PUBKEY)) {
                        final PublicKey publicKey = CryptoUtils.bytes2pubkey(fileOrHex(options.valueOf(OPT_PUBKEY)));
                        if (AssertionVerifier.verify(authenticatorData, clientDataHash, signature, publicKey)) {
                            System.out.println("Verified OK.");
                        } else {
                            throw new GeneralSecurityException("Assertion not verified!");
                        }
                    }
                }
            } finally {
                if (transport != null)
                    transport.close();
            }
        } catch (Throwable e) {
            System.err.printf("%s: %s%n", e.getClass().getSimpleName(), e.getMessage());
            if (Boolean.parseBoolean(System.getenv().getOrDefault("FIDO_TRACE", "false"))) {
                e.printStackTrace(System.err);
            }
            exitWith(2);
        }
        exitWith(0);
    }


    static ObjectNode vendor_cbor(ObjectNode msg, CTAP2Transport transport) throws IOException {
        byte[] payload = cborMapper.writeValueAsBytes(msg);
        System.out.println("CBOR >>>\n" + CBORDiag.diag(payload));

        byte[] resp = ctap2body(ctap2command(CTAP2Command.vendorCBOR, payload), transport);
        System.out.println("CBOR <<<\n" + CBORDiag.diag(resp));
        return cbor2object(CTAP2Command.vendorCBOR, resp);
    }

    static IllegalArgumentException needUSB() {
        return new IllegalArgumentException(String.format("Need a USB device %s! Use %s", Platform.isLinux() ? "path" : "name", OPT_USB));
    }

    // Ask for a touch on all CBOR capable candidates at once; empty if none can take part
    static Optional<HidDevice> touchPick(List<HidDevice> candidates) throws IOException, InterruptedException {
        CallbackHandler quiet = callbacks -> {
            // One message for all, instead of one "Touch" per device
        };
        var opened = new ArrayList<USBTransport>();
        try {
            for (HidDevice device : candidates) {
                opened.add(USBTransport.getInstance(device, quiet));
            }
            List<Integer> able = IntStream.range(0, opened.size()).filter(i -> opened.get(i).getMetadata().getTransportVersions().contains(CTAPVersion.FIDO_2_0)).boxed().toList();
            if (able.isEmpty())
                return Optional.empty();

            try {
                handler.handle(new Callback[]{new TextOutputCallback(TextOutputCallback.INFORMATION, "Touch the device you want to use")});
            } catch (UnsupportedCallbackException e) {
                throw new IllegalStateException("Invalid codebase");
            }

            Integer winner = null;
            try (var pool = Executors.newFixedThreadPool(able.size())) {
                var done = new ExecutorCompletionService<DeviceSelection.Outcome>(pool);
                var index = new HashMap<Future<DeviceSelection.Outcome>, Integer>();
                for (int i : able) {
                    var transport = opened.get(i);
                    index.put(done.submit(() -> DeviceSelection.touch(transport)), i);
                }
                try {
                    for (int n = 0; n < able.size() && winner == null; n++) {
                        var f = done.take();
                        try {
                            if (f.get() == DeviceSelection.Outcome.TOUCHED)
                                winner = index.get(f);
                        } catch (ExecutionException e) {
                            // This one failed, others may still be touched
                        }
                    }
                } finally {
                    // Release the rest; pool.close() then waits for their transactions to end
                    for (int i : able) {
                        if (!Objects.equals(i, winner)) {
                            try {
                                opened.get(i).cancel();
                            } catch (IOException e) {
                                // Device gone, its thread ends with an error
                            }
                        }
                    }
                }
            }
            if (winner == null)
                throw new IllegalStateException("No device was touched");
            return Optional.of(candidates.get(winner));
        } finally {
            for (USBTransport transport : opened) {
                transport.close();
            }
        }
    }

    // Permissions and rpId the action needs from a pinUvAuthToken, 0 for none
    record TokenScope(int permissions, String rpId) {
    }

    static TokenScope tokenScope(OptionSet options, Optional<SecurityKeyFile> sshKey) {
        if (options.has(OPT_REGISTER))
            return new TokenScope(ClientPINPermission.mc.v, domain(options.valueOf(OPT_REGISTER)));
        if (options.has(OPT_AUTHENTICATE))
            return new TokenScope(ClientPINPermission.ga.v, domain(options.valueOf(OPT_AUTHENTICATE)));
        if (options.has(OPT_SSH_SIGN))
            return sshKey.map(k -> new TokenScope(ClientPINPermission.ga.v, SSHSigning.application(k.key())))
                    .orElseGet(() -> new TokenScope(ClientPINPermission.cm.v | ClientPINPermission.ga.v, options.valueOf(OPT_SSH_APPLICATION)));
        if (options.has(OPT_LIST_CREDENTIALS) || options.has(OPT_DELETE))
            return new TokenScope(ClientPINPermission.cm.v, null);
        if (configCommand(options).isPresent())
            return new TokenScope(ClientPINPermission.acfg.v, null);
        return new TokenScope(0, null);
    }

    // authenticatorConfig the options ask for, without token and protocol
    static Optional<ConfigCommand> configCommand(OptionSet options) {
        if (options.has(OPT_ENABLE_EA))
            return Optional.of(ConfigCommand.enableEnterpriseAttestation());
        if (options.has(OPT_TOGGLE_ALWAYS_UV))
            return Optional.of(ConfigCommand.toggleAlwaysUv());
        if (options.has(OPT_MIN_PIN_LENGTH))
            return Optional.of(ConfigCommand.setMinPINLength().withNewMinPINLength(options.valueOf(OPT_MIN_PIN_LENGTH)));
        return Optional.empty();
    }

    // Domain of user@domain or a plain domain, as the register and authenticate actions parse it
    static String domain(String q) {
        if (q.contains("@")) {
            String[] elements = q.split("@");
            return elements.length == 2 ? elements[1] : null;
        }
        return q.contains(".") ? q : null;
    }

    static String getPIN(OptionSet options) {
        if (options.has(OPT_PIN) && options.hasArgument(OPT_PIN))
            return options.valueOf(OPT_PIN);

        PasswordCallback[] pc = {new PasswordCallback("Authenticator PIN", true)};
        try {
            handler.handle(pc);
        } catch (IOException | UnsupportedCallbackException e) {
            throw new RuntimeException("Can not log into authenticator: " + e.getMessage(), e);
        }
        return String.valueOf(pc[0].getPassword());
    }

    static String padLeft(int n, String s) {
        StringBuffer buf = new StringBuffer();
        for (int i = 0; i < n; ++i) {
            buf.append(" ");
        }
        buf.append(s);
        return buf.toString();
    }

    static boolean isZero(UUID uuid) {
        return uuid.getMostSignificantBits() == 0 && uuid.getLeastSignificantBits() == 0;
    }
}
