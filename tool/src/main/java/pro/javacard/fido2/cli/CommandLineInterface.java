// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.cli;

import com.sun.jna.LastErrorException;
import com.sun.jna.Native;
import com.sun.jna.Platform;
import com.sun.jna.win32.StdCallLibrary;
import joptsimple.*;
import joptsimple.util.PathConverter;
import pro.javacard.fido2.common.COSE;
import pro.javacard.ssh.openssh.SecurityKeyFile;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.Stream;

abstract class CommandLineInterface {
    static final String VERSION = Optional.ofNullable(CommandLineInterface.class.getPackage().getImplementationVersion()).orElse("development");
    static final String URL = "https://github.com/martinpaljak/YAFU/wiki/YAFU-command-line-utility";
    protected static OptionParser parser = new OptionParser();

    // Generic options
    protected static OptionSpec<Void> OPT_VERSION = parser.acceptsAll(Arrays.asList("V", "version"), "Show program version");
    protected static OptionSpec<Void> OPT_HELP = parser.acceptsAll(Arrays.asList("h", "help"), "Show information about the program").forHelp();
    protected static OptionSpec<Void> OPT_DEBUG = parser.acceptsAll(Arrays.asList("debug"), "Show wire traces");
    protected static OptionSpec<Void> OPT_VERBOSE = parser.acceptsAll(Arrays.asList("v", "verbose"), "Show CBOR messages");

    protected static OptionSpec<Void> OPT_SHORT = parser.acceptsAll(Arrays.asList("S"), "Use short APDU mode");

    // Transport options
    protected static OptionSpec<String> OPT_USB = parser.acceptsAll(Arrays.asList("U", "usb"), "Use specific USB HID device").withOptionalArg().describedAs("name/path");
    protected static OptionSpec<String> OPT_NFC = parser.acceptsAll(Arrays.asList("N", "nfc"), "Use specific NFC reader").withOptionalArg().describedAs("reader");
    protected static OptionSpec<String> OPT_TCP = parser.acceptsAll(Arrays.asList("T", "tcp"), "Use APDU over TCP (test)").withOptionalArg().describedAs("host:port");

    // Universal options
    protected static OptionSpec<Void> OPT_U2F = parser.acceptsAll(Arrays.asList("1", "u2f"), "Force use of U2F");

    // Registration/authentication
    protected static OptionSpec<Void> OPT_WINK = parser.acceptsAll(Arrays.asList("W", "wink"), "Wink ;)");
    protected static OptionSpec<Void> OPT_RESET = parser.acceptsAll(Arrays.asList("reset"), "Reset authenticator");

    // PIN options
    protected static OptionSpec<String> OPT_PIN = parser.acceptsAll(Arrays.asList("p", "pin"), "Use PIN (FIDO2)").withOptionalArg().describedAs("PIN");
    protected static OptionSpec<String> OPT_CHANGE_PIN = parser.acceptsAll(Arrays.asList("change-pin"), "Set new PIN (FIDO2)").withRequiredArg().describedAs("new PIN");


    // Credential Management
    protected static OptionSpec<Void> OPT_LIST_CREDENTIALS = parser.acceptsAll(Arrays.asList("l", "list-credentials"), "List credentials (pre)");
    protected static OptionSpec<String> OPT_DELETE = parser.acceptsAll(Arrays.asList("D", "delete"), "Delete credential (pre)").withRequiredArg().describedAs("user@domain|credential");

    // Authenticator configuration
    protected static OptionSpec<Void> OPT_ENABLE_EA = parser.acceptsAll(Arrays.asList("enable-ea"), "Enable enterprise attestation");
    protected static OptionSpec<Void> OPT_TOGGLE_ALWAYS_UV = parser.acceptsAll(Arrays.asList("toggle-always-uv"), "Toggle alwaysUv");
    protected static OptionSpec<Integer> OPT_MIN_PIN_LENGTH = parser.acceptsAll(Arrays.asList("min-pin-length"), "Set minimum PIN length").withRequiredArg().ofType(Integer.class).describedAs("length");

    // CTAP2/CTAP2 commands
    protected static OptionSpec<Void> OPT_GET_INFO = parser.acceptsAll(Arrays.asList("i", "info"), "Get info (FIDO2)");
    protected static OptionSpec<String> OPT_REGISTER = parser.acceptsAll(Arrays.asList("r", "register"), "Make credential / register").withRequiredArg().describedAs("[user@]domain");
    protected static OptionSpec<String> OPT_AUTHENTICATE = parser.acceptsAll(Arrays.asList("a", "authenticate"), "Get assertion / authenticate").withRequiredArg().describedAs("[user@]domain");

    // Arguments for registration/authentication
    protected static OptionSpec<Integer> OPT_EA = parser.acceptsAll(Arrays.asList("ea", "enterprise"),  "Enterprise Attestation (FIDO2)").withOptionalArg().ofType(Integer.class).defaultsTo(1);
    protected static OptionSpec<Void> OPT_RK = parser.acceptsAll(Arrays.asList("rk", "discoverable"), "Discoverable (FIDO2)");
    protected static OptionSpec<String> OPT_HMAC_SECRET = parser.acceptsAll(Arrays.asList("hmac-secret"), "Use hmac-secret (FIDO2)").withOptionalArg().describedAs("hex");
    protected static OptionSpec<Integer> OPT_PROTECT = parser.acceptsAll(Arrays.asList("protect"), "Use credProtect (FIDO2)").withRequiredArg().ofType(Integer.class);
    protected static OptionSpec<String> OPT_UID = parser.accepts("uid", "User identifier").withRequiredArg().describedAs("value/file");

    protected static OptionSpec<String> OPT_PUBKEY = parser.acceptsAll(Arrays.asList("pubkey"), "Credential public key").withRequiredArg().describedAs("value/file");

    protected static OptionSpec<String> OPT_CLIENTDATAHASH = parser.acceptsAll(Arrays.asList("client-data-hash"), "Client data hash").withRequiredArg().describedAs("hex/b64url");

    protected static OptionSpec<String> OPT_CREDENTIAL = parser.acceptsAll(Arrays.asList("c", "credential"), "Credential ID").withRequiredArg().describedAs("hex/b64url/file");
    protected static OptionSpec<Void> OPT_NO_UP = parser.acceptsAll(Arrays.asList("no-up", "no-presence"), "Do not require UP (touch)");
    protected static OptionSpec<Void> OPT_UV = parser.acceptsAll(Arrays.asList("uv", "verification"), "Do UV (PIN/biometrics)");

    protected static OptionSpec<Void> OPT_P256 = parser.acceptsAll(Arrays.asList("p256"), "Use P-256 keys");
    protected static OptionSpec<Void> OPT_ED25519 = parser.acceptsAll(Arrays.asList("ed25519"), "Use Ed25519 keys");
    protected static OptionSpec<Void> OPT_P384 = parser.acceptsAll(Arrays.asList("p384"), "Use P-384 keys");
    protected static OptionSpec<Void> OPT_MLDSA44 = parser.acceptsAll(Arrays.asList("mldsa44"), "Use ML-DSA-44 keys");
    protected static OptionSpec<Void> OPT_MLDSA65 = parser.acceptsAll(Arrays.asList("mldsa65"), "Use ML-DSA-65 keys");
    protected static OptionSpec<Void> OPT_MLDSA87 = parser.acceptsAll(Arrays.asList("mldsa87"), "Use ML-DSA-87 keys");

    // SSH signatures
    protected static OptionSpec<Path> OPT_SSH_SIGN = parser.acceptsAll(Arrays.asList("ssh-sign"), "Make SSH signature").withRequiredArg().withValuesConvertedBy(new PathConverter()).describedAs("file");
    protected static OptionSpec<Path> OPT_SSH_KEY = parser.acceptsAll(Arrays.asList("ssh-key"), "SSH key file").withRequiredArg().withValuesConvertedBy(new PathConverter()).describedAs("file");
    protected static OptionSpec<String> OPT_SSH_APPLICATION = parser.acceptsAll(Arrays.asList("ssh-application"), "SSH application").withRequiredArg().describedAs("RP ID").defaultsTo(SSHSigning.APPLICATION);
    protected static OptionSpec<String> OPT_SSH_NAMESPACE = parser.acceptsAll(Arrays.asList("ssh-namespace"), "SSH signature namespace").withRequiredArg().describedAs("namespace").defaultsTo(SSHSigning.NAMESPACE);
    protected static OptionSpec<String> OPT_SSH_WEBAUTHN = parser.acceptsAll(Arrays.asList("ssh-webauthn"), "Use WebAuthn signature").withRequiredArg().describedAs("origin");

    // Credential algorithm, P-256 unless asked otherwise
    static COSE.Algorithm algorithm(OptionSet options) {
        if (options.has(OPT_ED25519))
            return COSE.Algorithm.EdDSA;
        if (options.has(OPT_P384))
            return COSE.Algorithm.ES384;
        if (options.has(OPT_MLDSA44))
            return COSE.Algorithm.ML_DSA_44;
        if (options.has(OPT_MLDSA65))
            return COSE.Algorithm.ML_DSA_65;
        if (options.has(OPT_MLDSA87))
            return COSE.Algorithm.ML_DSA_87;
        return COSE.Algorithm.ES256;
    }

    protected static <V> Optional<V> optional(OptionSet args, OptionSpec<V> v) {
        return args.hasArgument(v) ? Optional.ofNullable(args.valueOf(v)) : Optional.empty();
    }

    protected static OptionSet parseArguments(String[] argv) throws IOException {
        OptionSet args = null;

        parser.formatHelpWith(new BuiltinHelpFormatter(100, 3));
        // Parse arguments
        try {
            args = parser.parse(argv);
        } catch (OptionException e) {
            parser.printHelpOn(System.err);
            System.err.println();
            System.err.println("More information: " + URL);
            System.err.println();
            if (e.getCause() != null) {
                System.err.println(e.getMessage() + ": " + e.getCause().getMessage());
            } else {
                System.err.println(e.getMessage());
            }
            exitWith(1);
            throw new IllegalStateException("XXX: never reached but makes spotbugs happy."); // XXX
        }

        if (args.nonOptionArguments().size() > 0) {
            System.err.println();
            System.err.println("Invalid non-option arguments: " + args.nonOptionArguments().stream().map(Object::toString).collect(Collectors.joining(" ")));
            System.err.println("Try yafu --help");
            exitWith(1);
        }

        if (args.has(OPT_HELP) || args.specs().size() == 0) {
            parser.printHelpOn(System.out);
            System.err.println();
            System.err.println("More information: " + URL);

            if (Platform.isWindows()) {
                System.out.println();
                System.out.println("NB! This tool must be run as an Administrator on Windows!");
            }
            exitWith(0);
        }

        return args;
    }


    static void exitWith(int code) {
        if (Platform.isWindows()) {
            // If run via wrapper and uac was triggered to open a new window, then PROMPT is not present
            if (System.getenv().containsKey("FIDO_EXE_WRAPPER") && !System.getenv().containsKey("PROMPT")) {
                System.console().readLine("Press ENTER to close this window ...");
            }
        }
        System.exit(code);
    }

    static boolean requiresPIN(OptionSet options) {
        return Stream.of(
                OPT_CHANGE_PIN,
                OPT_LIST_CREDENTIALS,
                OPT_DELETE,
                OPT_REGISTER,
                OPT_AUTHENTICATE,
                OPT_ENABLE_EA,
                OPT_TOGGLE_ALWAYS_UV,
                OPT_MIN_PIN_LENGTH
        ).anyMatch(options::has);
    }

    // As above, with the key file --ssh-sign uses, if any
    static boolean requiresPIN(OptionSet options, Optional<SecurityKeyFile> sshKey) {
        return requiresPIN(options) || options.has(OPT_SSH_SIGN) && sshNeedsPIN(sshKey);
    }

    // A discoverable credential is found with the PIN. A key file says if the key wants it.
    static boolean sshNeedsPIN(Optional<SecurityKeyFile> sshKey) {
        return sshKey.map(SecurityKeyFile::verificationRequired).orElse(true);
    }

    static boolean noAction(OptionSet options) {
        return !(options.has(OPT_GET_INFO) || options.has(OPT_WINK) || options.has(OPT_RESET) || options.has(OPT_PIN) || options.has(OPT_SSH_SIGN) || requiresPIN(options));
    }

    // See https://stackoverflow.com/questions/18631597/java-on-windows-test-if-a-java-application-is-run-as-an-elevated-process-with
    interface Shell32 extends StdCallLibrary {
        boolean IsUserAnAdmin() throws LastErrorException;
    }

    static final Shell32 INSTANCE = Platform.isWindows() ? Native.load("shell32", Shell32.class) : null;

    static boolean isUserWindowsAdmin() {
        return INSTANCE != null && INSTANCE.IsUserAnAdmin();
    }
}
