package app.hatchlock.vault;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * A JSON value as format 7 reads and writes it (docs/vault-format-7.md, section 8): objects keep
 * the order of their members, numbers keep their literal text ({@code 1e2}, {@code 1.50} and a
 * 30-digit integer stay exactly as written), and {@link #canonical()} writes the canonical form
 * of 8.4. Jackson's tree model keeps neither (spec 23, problem 4), so this type is built from
 * Jackson's streaming parser. Instances are immutable. Entry JSON holds no secret, only
 * references to secret records, so strings are fine here. Public for the reference merge of
 * docs/sync-1.md ({@code app.hatchlock.sync}), which works on the same plaintext JSON.
 */
public sealed interface JsonValue {

    /** The longest number literal format 7 accepts (8.1). */
    int MAX_NUMBER_LITERAL = 100;

    /** One member of an object. */
    record Member(String key, JsonValue value) {
    }

    /** An object; its keys are distinct (compared as code points, which for valid UTF-16 is {@link String#equals}). */
    record Obj(List<Member> members) implements JsonValue {

        public static final Obj EMPTY = new Obj(List.of());

        public Obj {
            members = List.copyOf(members);
            if (members.size() <= 32) { // the objects of an entry: compared pairwise, no set allocated
                for (int i = 1; i < members.size(); i++) {
                    for (int j = 0; j < i; j++) {
                        if (members.get(i).key().equals(members.get(j).key())) {
                            throw new IllegalArgumentException("Duplicate key \"" + members.get(i).key() + "\"");
                        }
                    }
                }
            } else {
                Set<String> keys = new HashSet<>();
                for (Member member : members) {
                    if (!keys.add(member.key())) {
                        throw new IllegalArgumentException("Duplicate key \"" + member.key() + "\"");
                    }
                }
            }
        }

        /** @return the value of {@code key}, null if absent */
        public JsonValue get(String key) {
            for (Member member : members) {
                if (member.key().equals(key)) {
                    return member.value();
                }
            }
            return null;
        }

        public boolean has(String key) {
            return get(key) != null;
        }

        public List<String> keys() {
            return members.stream().map(Member::key).toList();
        }

        public boolean isEmpty() {
            return members.isEmpty();
        }
    }

    record Arr(List<JsonValue> items) implements JsonValue {

        public static final Arr EMPTY = new Arr(List.of());

        public Arr {
            items = List.copyOf(items);
        }
    }

    record Str(String value) implements JsonValue {

        public Str {
            requireValidUtf16(value);
        }
    }

    /** A number, kept as its RFC 8259 literal. */
    record Num(String literal) implements JsonValue {

        /** Compiled once: {@link String#matches} would compile it for every number (an import writes thousands). */
        private static final java.util.regex.Pattern NUMBER =
                java.util.regex.Pattern.compile("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");

        public Num {
            if (literal.length() > MAX_NUMBER_LITERAL || !NUMBER.matcher(literal).matches()) {
                throw new IllegalArgumentException("Invalid number literal");
            }
        }

        public static Num of(long value) {
            return value >= 0 && value < SMALL.length ? SMALL[(int) value] : new Num(Long.toString(value));
        }

        /** 0 to 15: a revision is mostly small, and every entry written has one. */
        private static final Num[] SMALL = java.util.stream.IntStream.range(0, 16)
                .mapToObj(i -> new Num(Integer.toString(i))).toArray(Num[]::new);

    }

    record Bool(boolean value) implements JsonValue {

        static final Bool TRUE = new Bool(true);
        static final Bool FALSE = new Bool(false);

        public static Bool of(boolean value) {
            return value ? TRUE : FALSE;
        }
    }

    enum Null implements JsonValue {
        NULL
    }

    /**
     * Nesting depth: 0 for a string, number, boolean or null, 1 for an array or object of such
     * values, and so on. Format 7 counts an undefined value such as {@code ext} as depth 1 and
     * allows at most 32 (8.1), which is {@code depth() <= 32} of that value.
     */
    default int depth() {
        int inner = 0;
        if (this instanceof Obj(List<Member> members)) {
            for (Member member : members) {
                inner = Math.max(inner, member.value().depth());
            }
            return 1 + inner;
        }
        if (this instanceof Arr(List<JsonValue> items)) {
            for (JsonValue item : items) {
                inner = Math.max(inner, item.depth());
            }
            return 1 + inner;
        }
        return 0;
    }

    /** The canonical form (8.4) of this value: no white space, members in their order, the escaping of 8.4. */
    default byte[] canonical() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        write(this, out);
        return out.toByteArray();
    }

    // ---- parsing (8.1) ----

    /**
     * Parses one JSON text by the reader rules of 8.1: UTF-8 without byte order mark, one
     * object and nothing after it but white space, no comments, {@code NaN} or single quotes,
     * no duplicate key at any depth (keys compared after unescaping), strings of valid UTF-16,
     * number literals of at most {@value #MAX_NUMBER_LITERAL} characters, and no array or
     * object nested deeper than {@code maxDepth} counted from the root object (depth 1). The
     * depth rule of undefined values (32, counted from the value) is the caller's: it knows
     * where they are.
     *
     * @throws IllegalArgumentException if any rule is broken
     */
    static Obj parse(byte[] utf8, int maxDepth) {
        String text;
        try {
            text = UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(utf8)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("The JSON is not valid UTF-8", e);
        }
        if (!text.isEmpty() && text.charAt(0) == '﻿') {
            throw new IllegalArgumentException("The JSON starts with a byte order mark");
        }
        // Parsed from the decoded text: from bytes, Jackson would detect UTF-16 and UTF-32 by their zero bytes.
        JsonFactory factory = JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(maxDepth + 1).build())
                .build();
        try (JsonParser parser = factory.createParser(text)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                throw new IllegalArgumentException("The JSON is not an object");
            }
            Obj root = (Obj) read(parser, 1, maxDepth);
            if (parser.nextToken() != null) {
                throw new IllegalArgumentException("Trailing data after the JSON object");
            }
            return root;
        } catch (IOException e) {
            throw new IllegalArgumentException("Invalid JSON: " + e.getMessage(), e);
        }
    }

    private static JsonValue read(JsonParser parser, int depth, int maxDepth) throws IOException {
        JsonToken token = parser.currentToken();
        if ((token == JsonToken.START_OBJECT || token == JsonToken.START_ARRAY) && depth > maxDepth) {
            throw new IllegalArgumentException("The JSON is nested too deeply");
        }
        return switch (token) {
            case START_OBJECT -> {
                List<Member> members = new ArrayList<>();
                Set<String> keys = new HashSet<>();
                while (parser.nextToken() == JsonToken.FIELD_NAME) {
                    String key = parser.currentName();
                    requireValidUtf16(key);
                    if (!keys.add(key)) {
                        throw new IllegalArgumentException("Duplicate key \"" + key + "\"");
                    }
                    parser.nextToken();
                    members.add(new Member(key, read(parser, depth + 1, maxDepth)));
                }
                yield new Obj(members);
            }
            case START_ARRAY -> {
                List<JsonValue> items = new ArrayList<>();
                while (parser.nextToken() != JsonToken.END_ARRAY) {
                    items.add(read(parser, depth + 1, maxDepth));
                }
                yield new Arr(items);
            }
            case VALUE_STRING -> new Str(parser.getText());
            case VALUE_NUMBER_INT, VALUE_NUMBER_FLOAT -> {
                String literal = parser.getText();
                if (literal.length() > MAX_NUMBER_LITERAL) {
                    throw new IllegalArgumentException("A number literal is longer than " + MAX_NUMBER_LITERAL + " characters");
                }
                yield new Num(literal);
            }
            case VALUE_TRUE -> Bool.TRUE;
            case VALUE_FALSE -> Bool.FALSE;
            case VALUE_NULL -> Null.NULL;
            default -> throw new IllegalArgumentException("Unexpected JSON token " + token);
        };
    }

    /** @throws IllegalArgumentException if the text contains an unpaired surrogate */
    static void requireValidUtf16(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new IllegalArgumentException("A string contains an unpaired surrogate");
            }
        }
    }

    // ---- canonical form (8.4) ----

    static void write(JsonValue value, ByteArrayOutputStream out) {
        switch (value) {
            case Obj(List<Member> members) -> {
                out.write('{');
                for (int i = 0; i < members.size(); i++) {
                    if (i > 0) {
                        out.write(',');
                    }
                    writeString(members.get(i).key(), out);
                    out.write(':');
                    write(members.get(i).value(), out);
                }
                out.write('}');
            }
            case Arr(List<JsonValue> items) -> {
                out.write('[');
                for (int i = 0; i < items.size(); i++) {
                    if (i > 0) {
                        out.write(',');
                    }
                    write(items.get(i), out);
                }
                out.write(']');
            }
            case Str(String text) -> writeString(text, out);
            case Num(String literal) -> out.writeBytes(literal.getBytes(UTF_8));
            case Bool(boolean b) -> out.writeBytes((b ? "true" : "false").getBytes(UTF_8));
            case Null ignored -> out.writeBytes("null".getBytes(UTF_8));
        }
    }

    /**
     * A string with the escaping of 8.4: {@code "} and {@code \} as {@code \"} and {@code \\};
     * the five short escapes; other code points below U+0020 as <code>&#92;u00XX</code>; code points
     * outside the Basic Multilingual Plane as two <code>&#92;uXXXX</code> escapes; everything else,
     * {@code /} and U+007F included, as UTF-8. Hex digits are upper case.
     */
    static void writeString(String text, ByteArrayOutputStream out) {
        out.write('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"' -> twoBytes('\\', '"', out);
                case '\\' -> twoBytes('\\', '\\', out);
                case '\b' -> twoBytes('\\', 'b', out);
                case '\f' -> twoBytes('\\', 'f', out);
                case '\n' -> twoBytes('\\', 'n', out);
                case '\r' -> twoBytes('\\', 'r', out);
                case '\t' -> twoBytes('\\', 't', out);
                default -> {
                    if (c < 0x20) {
                        escape(c, out);
                    } else if (Character.isHighSurrogate(c) && i + 1 < text.length()
                            && Character.isLowSurrogate(text.charAt(i + 1))) {
                        escape(c, out);
                        escape(text.charAt(++i), out);
                    } else if (Character.isSurrogate(c)) {
                        throw new IllegalArgumentException("A string contains an unpaired surrogate");
                    } else if (c < 0x80) { // UTF-8 written directly: no String and array per character
                        out.write(c);
                    } else if (c < 0x800) {
                        out.write(0xc0 | c >> 6);
                        out.write(0x80 | c & 0x3f);
                    } else {
                        out.write(0xe0 | c >> 12);
                        out.write(0x80 | c >> 6 & 0x3f);
                        out.write(0x80 | c & 0x3f);
                    }
                }
            }
        }
        out.write('"');
    }

    private static void twoBytes(char first, char second, ByteArrayOutputStream out) {
        out.write(first);
        out.write(second);
    }

    private static void escape(char c, ByteArrayOutputStream out) {
        String hex = "0123456789ABCDEF";
        out.write('\\');
        out.write('u');
        out.write(hex.charAt(c >> 12));
        out.write(hex.charAt((c >> 8) & 0xf));
        out.write(hex.charAt((c >> 4) & 0xf));
        out.write(hex.charAt(c & 0xf));
    }

    /**
     * Bytes of the canonical form of a string, quotes included (8.4): per code point 1 for
     * U+0020–U+007F other than {@code "} and {@code \}, 2 for those and the five short escapes,
     * 6 for other code points below U+0020, 2 for U+0080–U+07FF, 3 for the rest of the Basic
     * Multilingual Plane and 12 outside it; plus 2.
     */
    static int canonicalLength(String text) {
        int length = 2;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
                length += 2;
            } else if (c < 0x20) {
                length += 6;
            } else if (Character.isHighSurrogate(c) && i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) {
                length += 12;
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new IllegalArgumentException("A string contains an unpaired surrogate");
            } else {
                length += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
            }
        }
        return length;
    }
}
