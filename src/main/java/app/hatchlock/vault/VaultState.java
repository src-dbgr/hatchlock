package app.hatchlock.vault;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The plaintext of the state record of format 6: everything the vault remembers besides its
 * entries and slots, as one JSON object, sealed under the record key with aad
 * {@code "vault-state"} and covered by the manifest (docs/vault-format-6.md, section 11). Keys of
 * format 6:
 * <pre>
 *   migratedFrom      integer   the format the vault had before it was updated to 6 (2..5); absent for a vault created as 6
 *   migratedAt        string    when that update ran (ISO-8601 instant, UTC)
 *   recoveryCode      object    {"requiredSince": instant}: the mandatory recovery code is due (since the update)
 *   preUpdateBackups  array     [{"file": string, "fromFormat": integer, "created": instant}]: copies saved before an update
 *   rotation          object    {"since": instant, "entries": [entry id, ...]}: open rotation list of a re-key
 * </pre>
 * Every key is optional. Keys this version does not know (written by a later version of the
 * same format) are kept unchanged when the record is rewritten (concept 15.7, rule 3); a known
 * key with a value of the wrong type is a damaged record. Instances are immutable.
 */
final class VaultState {

    static final byte[] AAD = "vault-state".getBytes(US_ASCII);

    static final String MIGRATED_FROM = "migratedFrom";
    static final String MIGRATED_AT = "migratedAt";
    static final String RECOVERY_CODE = "recoveryCode";
    static final String PRE_UPDATE_BACKUPS = "preUpdateBackups";
    static final String ROTATION = "rotation";
    private static final Set<String> KNOWN = Set.of(MIGRATED_FROM, MIGRATED_AT, RECOVERY_CODE, PRE_UPDATE_BACKUPS, ROTATION);

    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .enable(DeserializationFeature.USE_BIG_INTEGER_FOR_INTS)
            .disable(JsonParser.Feature.ALLOW_COMMENTS)
            .build();

    /** A copy of the vault saved before an update of its format. */
    record Backup(String file, int fromFormat, Instant created) {
    }

    private final ObjectNode json;

    private VaultState(ObjectNode json) {
        this.json = json;
    }

    static VaultState empty() {
        return new VaultState(JsonNodeFactory.instance.objectNode());
    }

    /**
     * @throws IllegalArgumentException if it is not a JSON object, has a duplicate key, or a known
     *                                  key has a value of the wrong type
     */
    static VaultState parse(byte[] utf8) {
        JsonNode node;
        try {
            node = MAPPER.readTree(utf8);
        } catch (IOException e) {
            throw new IllegalArgumentException("The vault state is not valid JSON", e);
        }
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("The vault state is not a JSON object");
        }
        VaultState state = new VaultState((ObjectNode) node);
        state.validate();
        return state;
    }

    /** The UTF-8 JSON: known keys in the order they were set, unknown ones where they were read. */
    byte[] encode() {
        try {
            return MAPPER.writeValueAsBytes(json);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("The vault state cannot be serialised", e);
        }
    }

    private void validate() {
        if (json.has(MIGRATED_FROM)) {
            JsonNode from = json.get(MIGRATED_FROM);
            if (!from.isIntegralNumber() || !from.canConvertToInt() || from.intValue() < 2 || from.intValue() > 5) {
                throw new IllegalArgumentException("Invalid " + MIGRATED_FROM);
            }
        }
        instant(json, MIGRATED_AT);
        if (json.has(RECOVERY_CODE)) {
            instant(object(json, RECOVERY_CODE), "requiredSince");
        }
        preUpdateBackups();
        if (json.has(ROTATION)) {
            ObjectNode rotation = object(json, ROTATION);
            instant(rotation, "since");
            JsonNode entries = rotation.get("entries");
            if (entries == null || !entries.isArray()) {
                throw new IllegalArgumentException("Invalid rotation list");
            }
            for (JsonNode id : entries) {
                if (!id.isTextual() || !UUID.fromString(id.textValue()).toString().equals(id.textValue())) {
                    throw new IllegalArgumentException("Invalid entry id in the rotation list");
                }
            }
        }
    }

    private static ObjectNode object(JsonNode parent, String key) {
        JsonNode node = parent.get(key);
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("Invalid " + key);
        }
        return (ObjectNode) node;
    }

    /** The instant at {@code key}, empty if absent; throws if present but not an ISO-8601 instant. */
    private static Optional<Instant> instant(JsonNode parent, String key) {
        JsonNode node = parent.get(key);
        if (node == null) {
            return Optional.empty();
        }
        if (!node.isTextual()) {
            throw new IllegalArgumentException("Invalid " + key);
        }
        try {
            return Optional.of(Instant.parse(node.textValue()));
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Invalid " + key, e);
        }
    }

    Optional<Integer> migratedFrom() {
        return json.has(MIGRATED_FROM) ? Optional.of(json.get(MIGRATED_FROM).intValue()) : Optional.empty();
    }

    Optional<Instant> migratedAt() {
        return instant(json, MIGRATED_AT);
    }

    /** Since when the mandatory recovery code is due; empty if it is not (phase 2 of the concept). */
    Optional<Instant> recoveryCodeRequiredSince() {
        return json.has(RECOVERY_CODE) ? instant(json.get(RECOVERY_CODE), "requiredSince") : Optional.empty();
    }

    List<Backup> preUpdateBackups() {
        List<Backup> backups = new ArrayList<>();
        JsonNode array = json.get(PRE_UPDATE_BACKUPS);
        if (array == null) {
            return backups;
        }
        if (!array.isArray()) {
            throw new IllegalArgumentException("Invalid " + PRE_UPDATE_BACKUPS);
        }
        for (JsonNode backup : array) {
            JsonNode file = backup.get("file");
            JsonNode from = backup.get("fromFormat");
            if (!backup.isObject() || file == null || !file.isTextual() || from == null || !from.isIntegralNumber()
                    || !from.canConvertToInt()) {
                throw new IllegalArgumentException("Invalid entry of " + PRE_UPDATE_BACKUPS);
            }
            backups.add(new Backup(file.textValue(), from.intValue(),
                    instant(backup, "created").orElseThrow(() -> new IllegalArgumentException("Invalid backup time"))));
        }
        return backups;
    }

    /**
     * The state after an update from {@code fromFormat}: the update's time, the recovery code
     * due from then on, and the backup written before it (if any) appended to the list.
     */
    VaultState migrated(int fromFormat, Instant at, Backup backup) {
        ObjectNode next = json.deepCopy();
        next.put(MIGRATED_FROM, fromFormat);
        next.put(MIGRATED_AT, at.toString());
        next.putObject(RECOVERY_CODE).put("requiredSince", at.toString());
        if (backup != null) {
            ArrayNode backups = next.has(PRE_UPDATE_BACKUPS) ? (ArrayNode) next.get(PRE_UPDATE_BACKUPS)
                    : next.putArray(PRE_UPDATE_BACKUPS);
            backups.addObject().put("file", backup.file()).put("fromFormat", backup.fromFormat())
                    .put("created", backup.created().toString());
        }
        return new VaultState(next);
    }

    /**
     * The state of a vault that has no recovery slot: the recovery code is due from {@code since}
     * on. Vaults created by the first builds of format 6, before recovery codes existed, have it;
     * new vaults are created with a recovery slot instead, and committing one removes the key
     * ({@link #recoveryCodeCommitted}).
     */
    VaultState recoveryCodeDue(Instant since) {
        ObjectNode next = json.deepCopy();
        next.putObject(RECOVERY_CODE).put("requiredSince", since.toString());
        return new VaultState(next);
    }

    /** The state once the recovery slot is written: the mandatory recovery code is no longer due. */
    VaultState recoveryCodeCommitted() {
        ObjectNode next = json.deepCopy();
        next.remove(RECOVERY_CODE);
        return new VaultState(next);
    }

    /** The keys this version does not know, in their order; they are kept on every rewrite. */
    Set<String> unknownKeys() {
        Set<String> unknown = new LinkedHashSet<>();
        for (Iterator<String> names = json.fieldNames(); names.hasNext(); ) {
            String name = names.next();
            if (!KNOWN.contains(name)) {
                unknown.add(name);
            }
        }
        return unknown;
    }

    /** The JSON value of a key, for tests. */
    JsonNode get(String key) {
        JsonNode node = json.get(key);
        return node == null ? null : node.deepCopy();
    }
}
