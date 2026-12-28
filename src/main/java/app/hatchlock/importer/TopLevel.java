package app.hatchlock.importer;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;

import java.io.IOException;
import java.util.HashSet;
import java.util.Set;

/**
 * The top-level members of a JSON export that tell what it is, read by streaming without building a tree or
 * decoding a large string: {@code encrypted}, {@code passwordProtected}, whether there are {@code items}, the
 * small values of a password-protected Bitwarden export ({@code salt} and the KDF parameters), and for its two
 * EncStrings ({@code encKeyValidation_DO_NOT_EDIT}, {@code data}) only where they are in the file's bytes.
 * Everything else, the items above all, is skipped by the parser: recognising a 5 MiB file costs a few
 * kilobytes, and its passwords are never read here.
 *
 * @param salt           the salt as written (at most 1 024 characters), null if absent
 * @param kdfType        null if absent or not an integer of at most 10 digits; likewise the other parameters
 * @param validation     the bytes of {@code encKeyValidation_DO_NOT_EDIT} between its quotes, null if absent
 * @param data           the bytes of {@code data} between its quotes, null if absent
 * @param vaults         whether there is an object {@code vaults} (a Proton Pass export, {@link ProtonPassJson})
 * @param attachments    where the array {@value BitwardenJsonExport#ATTACHMENTS_KEY} of this app's export is in the
 *                       file's bytes (from its {@code [} to after its {@code ]}), null if absent
 */
record TopLevel(boolean encrypted, boolean passwordProtected, boolean items, String salt, Long kdfType,
                Long kdfIterations, Long kdfMemory, Long kdfParallelism, Range validation, Range data,
                boolean vaults, Range attachments) {

    /** A string value in the file: bytes {@code from} (after the opening quote) to {@code to} (the closing quote). */
    record Range(int from, int to) {
        int length() {
            return to - from;
        }
    }

    private static final int MAX_SALT = 1024;

    /**
     * Reads the top level of {@code file}.
     *
     * @throws IllegalArgumentException if it is not a JSON object, malformed, nested too deeply, has a top-level key
     *                                  twice, or one of the EncStrings is not a plain string (an escape in it)
     */
    static TopLevel scan(byte[] file) {
        JsonFactory factory = JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(Math.max(SecretJson.MAX_DEPTH, ProtonPassJson.MAX_DEPTH))
                        .maxNumberLength(30)
                        .maxStringLength(file.length + 1)
                        .build())
                .build();
        boolean encrypted = false;
        boolean passwordProtected = false;
        boolean items = false;
        boolean vaults = false;
        String salt = null;
        Long kdfType = null;
        Long iterations = null;
        Long memory = null;
        Long parallelism = null;
        Range validation = null;
        Range data = null;
        Range attachments = null;
        Set<String> seen = new HashSet<>();
        try (JsonParser parser = factory.createParser(file)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The file is not a JSON object",
                        java.util.Map.of("problem", "notAnObject"));
            }
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                String name = parser.currentName();
                if (!seen.add(name)) {
                    throw SecretJson.duplicateKey(name);
                }
                JsonToken token = parser.nextToken();
                switch (name) {
                    case "encrypted" -> encrypted = token == JsonToken.VALUE_TRUE;
                    case "passwordProtected" -> passwordProtected = token == JsonToken.VALUE_TRUE;
                    case "items" -> items = token == JsonToken.START_ARRAY;
                    case "vaults" -> vaults = token == JsonToken.START_OBJECT;
                    case "salt" -> {
                        if (token == JsonToken.VALUE_STRING) {
                            Range range = range(parser, file, false);
                            salt = range != null && range.length() <= 4 * MAX_SALT ? parser.getText() : null;
                            if (salt != null && salt.length() > MAX_SALT) {
                                salt = null;
                            }
                        }
                    }
                    case "kdfType" -> kdfType = number(parser, token);
                    case "kdfIterations" -> iterations = number(parser, token);
                    case "kdfMemory" -> memory = number(parser, token);
                    case "kdfParallelism" -> parallelism = number(parser, token);
                    case "encKeyValidation_DO_NOT_EDIT" -> validation = token == JsonToken.VALUE_STRING
                            ? range(parser, file, true) : null;
                    case "data" -> data = token == JsonToken.VALUE_STRING ? range(parser, file, true) : null;
                    case BitwardenJsonExport.ATTACHMENTS_KEY -> {
                        if (token != JsonToken.START_ARRAY) {
                            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID,
                                    "The attachments of the export are not a list", java.util.Map.of("problem", "unreadable"));
                        }
                        long from = parser.currentTokenLocation().getByteOffset();
                        parser.skipChildren(); // the base64 is skipped, not decoded
                        long to = parser.currentLocation().getByteOffset();
                        if (from < 0 || to <= from || to > file.length) {
                            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID,
                                    "The JSON could not be read (attachments position)", java.util.Map.of("problem", "unreadable"));
                        }
                        attachments = new Range((int) from, (int) to);
                    }
                    default -> {
                    }
                }
                parser.skipChildren(); // an object or array (items above all) is skipped without being read into memory
            }
            if (parser.currentToken() != JsonToken.END_OBJECT || parser.nextToken() != null) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The JSON has data after its end",
                        java.util.Map.of("problem", "dataAfterEnd"));
            }
        } catch (IOException e) {
            throw SecretJson.invalidJson(e);
        }
        return new TopLevel(encrypted, passwordProtected, items, salt, kdfType, iterations, memory, parallelism,
                validation, data, vaults, attachments);
    }

    private static Long number(JsonParser parser, JsonToken token) throws IOException {
        if (token != JsonToken.VALUE_NUMBER_INT) {
            return null;
        }
        String text = parser.getText();
        return text.matches("[0-9]{1,10}") ? Long.parseLong(text) : null;
    }

    /**
     * Where the current string token is in the file's bytes, found from its start without decoding it. With
     * {@code plain}, a string with an escape (never in an EncString) is refused.
     */
    private static Range range(JsonParser parser, byte[] file, boolean plain) {
        long offset = parser.currentTokenLocation().getByteOffset();
        if (offset < 0 || offset >= file.length || file[(int) offset] != '"') {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The JSON could not be read (string position)",
                    java.util.Map.of("problem", "unreadable"));
        }
        int from = (int) offset + 1;
        for (int i = from; i < file.length; i++) {
            if (file[i] == '"') {
                return new Range(from, i);
            }
            if (file[i] == '\\') {
                if (plain) {
                    throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.EXPORT_DAMAGED, "An encrypted value of the export is not a plain string");
                }
                return null;
            }
        }
        throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.JSON_INVALID, "The JSON ends inside a string",
                java.util.Map.of("problem", "unreadable"));
    }
}
