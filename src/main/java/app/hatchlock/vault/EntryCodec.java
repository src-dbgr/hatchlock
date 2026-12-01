package app.hatchlock.vault;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * UTF-8 JSON form of the decrypted part of an {@link Entry} (everything but the id, which is
 * the record's associated data). Tokens are stored in their "spm1:" text form, times as
 * ISO-8601. The JSON contains no key and no password: a stored password is referenced by
 * the id of its own sealed secret record.
 * <pre>
 *   { site, url, username, notes,
 *     token | secret,                                  current password: a token or a secret id
 *     history: [ {token} | {secret}, ... ],            newest first
 *     created, updated }
 * </pre>
 * {@link #decodeLegacy} reads the format of vault versions 2 and 3 (token plus a list of
 * token strings), only for the migration.
 */
final class EntryCodec {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private EntryCodec() {
    }

    /** Exactly one of token and secret is set. */
    record PasswordRef(String token, String secret) {
    }

    record Payload(String site, String url, String username, String notes, String token, String secret,
                   List<PasswordRef> history, String created, String updated) {
    }

    record LegacyPayload(String site, String url, String username, String notes, String token, List<String> history,
                         String created, String updated) {
    }

    /** @return the JSON bytes; the caller wipes them */
    static byte[] encode(StoredEntry stored) {
        Entry entry = stored.entry();
        EntryDraft draft = entry.draft();
        List<PasswordRef> history = new ArrayList<>();
        for (int i = 0; i < entry.history().size(); i++) {
            Token token = entry.history().get(i).token();
            history.add(ref(token, stored.previousSecrets().get(i)));
        }
        PasswordRef current = ref(entry.token(), stored.secret());
        Payload payload = new Payload(draft.site(), draft.url(), draft.username(), draft.notes(), current.token(),
                current.secret(), history, entry.created().toString(), entry.updated().toString());
        try {
            return MAPPER.writeValueAsBytes(payload);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Entry cannot be serialised", e);
        }
    }

    private static PasswordRef ref(Token token, UUID secret) {
        return token != null ? new PasswordRef(TokenCodec.encode(token), null) : new PasswordRef(null, secret.toString());
    }

    /**
     * @throws VaultCorruptedException if the JSON is malformed (only possible after a
     *                                 successful authentication if the data was written by a buggy version)
     */
    static StoredEntry decode(UUID id, byte[] json) {
        try {
            Payload payload = MAPPER.readValue(json, Payload.class);
            if (payload == null || payload.created() == null || payload.updated() == null) {
                throw new VaultCorruptedException("Entry " + id + " is incomplete");
            }
            List<Entry.Previous> history = new ArrayList<>();
            List<UUID> previousSecrets = new ArrayList<>();
            if (payload.history() != null) {
                for (PasswordRef ref : payload.history()) {
                    requireExactlyOne(id, ref);
                    history.add(ref.token() != null ? Entry.Previous.of(TokenCodec.decode(ref.token())) : Entry.Previous.STORED);
                    previousSecrets.add(ref.secret() != null ? secretId(id, ref.secret()) : null);
                }
            }
            PasswordRef current = new PasswordRef(payload.token(), payload.secret());
            requireExactlyOne(id, current);
            Token token = current.token() == null ? null : TokenCodec.decode(current.token());
            UUID secret = current.secret() == null ? null : secretId(id, current.secret());
            EntryDraft draft = EntryDraft.stored(payload.site(), payload.url(), payload.username(), payload.notes());
            Entry entry = new Entry(id, draft, token, history, Instant.parse(payload.created()), Instant.parse(payload.updated()));
            return new StoredEntry(entry, secret, previousSecrets);
        } catch (IOException | InvalidTokenException | DateTimeParseException | IllegalArgumentException e) {
            throw new VaultCorruptedException("Entry " + id + " cannot be read", e);
        }
    }

    /** Reads an entry of vault versions 2 and 3: every password is derived from a token. */
    static Entry decodeLegacy(UUID id, byte[] json) {
        try {
            LegacyPayload payload = MAPPER.readValue(json, LegacyPayload.class);
            if (payload == null || payload.token() == null || payload.created() == null || payload.updated() == null) {
                throw new VaultCorruptedException("Entry " + id + " is incomplete");
            }
            List<Entry.Previous> history = new ArrayList<>();
            if (payload.history() != null) {
                for (String text : payload.history()) {
                    history.add(Entry.Previous.of(TokenCodec.decode(text)));
                }
            }
            EntryDraft draft = EntryDraft.stored(payload.site(), payload.url(), payload.username(), payload.notes());
            return new Entry(id, draft, TokenCodec.decode(payload.token()), history,
                    Instant.parse(payload.created()), Instant.parse(payload.updated()));
        } catch (IOException | InvalidTokenException | DateTimeParseException | IllegalArgumentException
                 | NullPointerException e) {
            throw new VaultCorruptedException("Entry " + id + " cannot be read", e);
        }
    }

    private static void requireExactlyOne(UUID id, PasswordRef ref) {
        if (ref == null || (ref.token() == null) == (ref.secret() == null)) {
            throw new VaultCorruptedException("Entry " + id + " has an invalid password reference");
        }
    }

    private static UUID secretId(UUID entry, String text) {
        UUID id = UUID.fromString(text);
        if (!id.toString().equals(text)) {
            throw new VaultCorruptedException("Entry " + entry + " refers to a non-canonical secret id");
        }
        return id;
    }
}
