package app.hatchlock.importer;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * A JSON document read for an import (a Bitwarden export), with every string value in an owned
 * {@code char[]}, never a {@link String}: passwords, hidden fields and one-time code keys can be wiped
 * ({@link #close()}). Object keys are Strings (they are names, not values). Built from Jackson's
 * streaming parser, which copies each string from its own buffer straight into the array (Jackson's
 * buffers remain, like the HTTP server's, DESIGN.md 7.3).
 * <p>
 * <b>Limits, checked while reading</b> so that a malicious file costs little: at most
 * {@link #MAX_DEPTH} levels of nesting (Jackson refuses deeper input before it reads it), at most
 * {@link #MAX_VALUES} values in all, numbers of at most 30 characters, keys of at most 200, no duplicate
 * keys. The caller limits the input size (5 MiB) before.
 */
final class SecretJson {

    /** Deepest nesting: a Bitwarden export needs five levels (items, an item, login, uris, a uri). */
    static final int MAX_DEPTH = 8;
    /** Most values in a document; 5 MiB of JSON with values of a few bytes each stays below it. */
    static final int MAX_VALUES = 1_000_000;

    private SecretJson() {
    }

    /** A JSON value. */
    sealed interface Node permits Obj, Arr, Str, Num, Bool, Null {
    }

    /**
     * An object; keys in file order, each once. Two arrays rather than a map: the objects of an export have a
     * few to twenty members, and a parse of thousands of items should not cost a map entry per member.
     */
    record Obj(String[] keys, Node[] values, int size) implements Node {

        Node get(String key) {
            for (int i = 0; i < size; i++) {
                if (keys[i].equals(key)) {
                    return values[i];
                }
            }
            return null;
        }
    }

    record Arr(List<Node> items) implements Node {
    }

    /** A string, owned: wiped by {@link Document#close()}. */
    record Str(char[] chars) implements Node {

        String text() {
            return new String(chars);
        }

        @Override
        public String toString() {
            return "Str[***]";
        }
    }

    /** A number as its literal. */
    record Num(String literal) implements Node {
    }

    record Bool(boolean value) implements Node {
        static final Bool TRUE = new Bool(true);
        static final Bool FALSE = new Bool(false);
    }

    record Null() implements Node {
        static final Null NULL = new Null();
    }

    /** A parsed document; {@link #close()} wipes every string value. */
    static final class Document implements AutoCloseable {
        private final Obj root;
        private final List<char[]> strings;

        private Document(Obj root, List<char[]> strings) {
            this.root = root;
            this.strings = strings;
        }

        Obj root() {
            return root;
        }

        @Override
        public void close() {
            strings.forEach(chars -> Arrays.fill(chars, '\0'));
        }
    }

    /**
     * Parses a document whose root is an object.
     *
     * @param json not modified; the caller wipes it
     * @throws IllegalArgumentException for invalid JSON or a broken limit; nothing is left unwiped
     */
    static Document parse(byte[] json) {
        return parse(json, MAX_DEPTH);
    }

    /**
     * Parses a document whose root is an object, with at most {@code maxDepth} levels of nesting (a Proton Pass
     * export nests deeper than a Bitwarden one).
     *
     * @param json not modified; the caller wipes it
     * @throws IllegalArgumentException for invalid JSON or a broken limit; nothing is left unwiped
     */
    static Document parse(byte[] json, int maxDepth) {
        return parse(json, maxDepth, null);
    }

    /**
     * {@link #parse(byte[], int)}, skipping the member {@code skipKey} of the root (if not null) without reading its
     * values into memory: the attachments of this app's export, read by streaming instead ({@link ExportAttachments}).
     */
    static Document parse(byte[] json, int maxDepth, String skipKey) {
        JsonFactory factory = JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(maxDepth)
                        .maxNumberLength(30)
                        .maxStringLength(json.length + 1)
                        .build())
                .build();
        List<char[]> strings = new ArrayList<>();
        boolean done = false;
        try (JsonParser parser = factory.createParser(json)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The file is not a JSON object",
                        java.util.Map.of("problem", "notAnObject"));
            }
            int[] count = {0};
            Obj root = (Obj) read(parser, 1, maxDepth, strings, count, skipKey);
            if (parser.nextToken() != null) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The JSON has data after its end",
                        java.util.Map.of("problem", "dataAfterEnd"));
            }
            done = true;
            return new Document(root, strings);
        } catch (IOException e) {
            // Jackson's message names the position, never a value of the file beyond a few characters of a token
            throw invalidJson(e);
        } finally {
            if (!done) {
                strings.forEach(chars -> Arrays.fill(chars, '\0'));
            }
        }
    }

    /** What a Jackson error says, without a quoted token of the file. */
    static String describe(IOException e) {
        return firstLine(e.getMessage());
    }

    private static String firstLine(String message) {
        if (message == null) {
            return "unreadable";
        }
        int at = message.indexOf('\n');
        String line = at < 0 ? message : message.substring(0, at);
        // never echo a value: Jackson quotes unexpected tokens; keep its description only
        int quote = line.indexOf('\'');
        return (quote < 0 ? line : line.substring(0, quote)).strip();
    }

    private static Node read(JsonParser parser, int depth, int maxDepth, List<char[]> strings, int[] count,
                             String skipKey) throws IOException {
        if (++count[0] > MAX_VALUES) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The JSON has more than " + MAX_VALUES + " values",
                    java.util.Map.of("problem", "tooManyValues", "max", MAX_VALUES));
        }
        JsonToken token = parser.currentToken();
        if ((token == JsonToken.START_OBJECT || token == JsonToken.START_ARRAY) && depth > maxDepth) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The JSON is nested too deeply",
                    java.util.Map.of("problem", "tooDeep", "max", maxDepth));
        }
        return switch (token) {
            case START_OBJECT -> {
                String[] keys = new String[8];
                Node[] values = new Node[8];
                int size = 0;
                Set<String> many = null; // the duplicate check of a large object; a small one is compared pairwise
                while (parser.nextToken() == JsonToken.FIELD_NAME) {
                    String key = parser.currentName(); // canonicalised by Jackson: a repeated key is one String
                    if (key.length() > 200) {
                        throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The JSON has a key longer than 200 characters",
                                java.util.Map.of("problem", "longKey", "max", 200));
                    }
                    boolean duplicate;
                    if (size < 32) {
                        duplicate = false;
                        for (int i = 0; i < size && !duplicate; i++) {
                            duplicate = keys[i].equals(key);
                        }
                    } else {
                        if (many == null) {
                            many = new HashSet<>(Arrays.asList(keys).subList(0, size));
                        }
                        duplicate = !many.add(key);
                    }
                    if (duplicate) {
                        throw duplicateKey(key);
                    }
                    parser.nextToken();
                    if (depth == 1 && key.equals(skipKey)) {
                        parser.skipChildren(); // strings inside are skipped by the parser, never buffered
                        continue;
                    }
                    Node value = read(parser, depth + 1, maxDepth, strings, count, null);
                    if (size == keys.length) {
                        keys = Arrays.copyOf(keys, size * 2);
                        values = Arrays.copyOf(values, size * 2);
                    }
                    keys[size] = key;
                    values[size++] = value;
                }
                yield new Obj(keys, values, size); // not trimmed: one copy less per object
            }
            case START_ARRAY -> {
                List<Node> items = new ArrayList<>();
                while (parser.nextToken() != JsonToken.END_ARRAY) {
                    items.add(read(parser, depth + 1, maxDepth, strings, count, null));
                }
                yield new Arr(items);
            }
            case VALUE_STRING -> {
                char[] chars = Arrays.copyOfRange(parser.getTextCharacters(), parser.getTextOffset(),
                        parser.getTextOffset() + parser.getTextLength());
                strings.add(chars);
                yield new Str(chars);
            }
            case VALUE_NUMBER_INT, VALUE_NUMBER_FLOAT -> new Num(parser.getText());
            case VALUE_TRUE -> Bool.TRUE;
            case VALUE_FALSE -> Bool.FALSE;
            case VALUE_NULL -> Null.NULL;
            default -> throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "Unexpected JSON token " + token,
                    java.util.Map.of("problem", "unreadable"));
        };
    }

    /** {@code JSON_INVALID} for a file that Jackson cannot read; {@code detail} names the position. */
    static IllegalArgumentException invalidJson(java.io.IOException e) {
        return new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID,
                "The file is not valid JSON (" + describe(e) + ")", java.util.Map.of("problem", "syntax", "detail", describe(e)), e);
    }

    /** {@code JSON_INVALID}: a key twice in one object (the key is a name of the format, not a value). */
    static IllegalArgumentException duplicateKey(String key) {
        String shown = BitwardenJson.shown(key, 40);
        return new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID,
                "The JSON has the key \"" + shown + "\" twice in one object",
                java.util.Map.of("problem", "duplicateKey", "key", shown));
    }
}
