// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import org.bouncycastle.util.encoders.Hex;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.io.JsonStringEncoder;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

// CBOR diagnostic notation (RFC 8949 section 8), indented for reading
public final class CBORDiag {
    static final int MAJOR_SHIFT = 5;
    static final int MAJOR_NINT = 1; // major types 0 and 1 are integers
    static final String INDENT = "  ";

    public static final Function<Byte, Optional<? extends Enum<?>>> NO_NAMES = b -> Optional.empty();

    private CBORDiag() {
    }

    public static String diag(byte[] cbor) {
        return diag(cbor, NO_NAMES);
    }

    // Integer keys of a top-level map get their name from the table as a comment
    public static String diag(byte[] cbor, Function<Byte, Optional<? extends Enum<?>>> names) {
        if (cbor.length == 0)
            return "";
        try (JsonParser p = CTAP2ProtocolHelpers.cborMapper.createParser(cbor)) {
            p.nextToken();
            return item(p, cbor, names, "");
        }
    }

    static String item(JsonParser p, byte[] cbor, Function<Byte, Optional<? extends Enum<?>>> names, String indent) {
        return switch (p.currentToken()) {
            case START_OBJECT -> map(p, cbor, names, indent);
            case START_ARRAY -> array(p, cbor, indent);
            case VALUE_EMBEDDED_OBJECT -> "h'" + Hex.toHexString(p.getBinaryValue()) + "'";
            case VALUE_STRING -> quote(p.getString());
            case VALUE_NUMBER_INT, VALUE_NUMBER_FLOAT -> p.getNumberValue().toString();
            case VALUE_TRUE -> "true";
            case VALUE_FALSE -> "false";
            case VALUE_NULL -> "null";
            default -> throw new IllegalArgumentException("Unexpected CBOR token: " + p.currentToken());
        };
    }

    static String map(JsonParser p, byte[] cbor, Function<Byte, Optional<? extends Enum<?>>> names, String indent) {
        var inner = indent + INDENT;
        var entries = new ArrayList<String>();
        while (p.nextToken() == JsonToken.PROPERTY_NAME) {
            var key = key(p, cbor, names);
            p.nextToken();
            entries.add(inner + key + ": " + item(p, cbor, NO_NAMES, inner));
        }
        return block("{", entries, "}", indent);
    }

    // Arrays of scalars stay on one line
    static String array(JsonParser p, byte[] cbor, String indent) {
        var inner = indent + INDENT;
        var items = new ArrayList<String>();
        var flat = true;
        while (p.nextToken() != JsonToken.END_ARRAY) {
            flat &= !p.currentToken().isStructStart();
            items.add(item(p, cbor, NO_NAMES, inner));
        }
        if (flat)
            return "[" + String.join(", ", items) + "]";
        return block("[", items.stream().map(i -> inner + i).toList(), "]", indent);
    }

    static String block(String open, List<String> lines, String close, String indent) {
        return lines.isEmpty() ? open + close : open + "\n" + String.join(",\n", lines) + "\n" + indent + close;
    }

    // Jackson gives every key as a string, so look at the major type of the key on the wire
    static String key(JsonParser p, byte[] cbor, Function<Byte, Optional<? extends Enum<?>>> names) {
        var name = p.currentName();
        var major = Byte.toUnsignedInt(cbor[(int) p.currentTokenLocation().getByteOffset()]) >> MAJOR_SHIFT;
        if (major > MAJOR_NINT)
            return quote(name);
        var k = new BigInteger(name);
        if (k.bitLength() >= Byte.SIZE)
            return name;
        return names.apply(k.byteValue()).map(n -> "/ " + n.name() + " / " + name).orElse(name);
    }

    static String quote(String s) {
        var sb = new StringBuilder("\"");
        JsonStringEncoder.getInstance().quoteAsString(s, sb);
        return sb.append('"').toString();
    }
}
