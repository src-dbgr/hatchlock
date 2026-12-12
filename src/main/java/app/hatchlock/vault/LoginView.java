package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * The bridge between the entries of format 7 ({@link EntryV2}) and the login model of the public
 * API ({@link Entry}, {@link EntryDraft}), which the web app and the command line use until they
 * know the other kinds:
 * <ul>
 *   <li>{@code title} is the site, the first of {@code urls} the url; {@code username} and
 *       {@code notes} are the same; the current password and the history are the same references;</li>
 *   <li>a write through the old API changes only these values and keeps everything else of the
 *       entry (further URLs, fields, tags, flags, {@code ext}, {@code crit}, unknown values) as it
 *       is; {@code rev} and {@code updated} follow 9.8: they change exactly when the content does;</li>
 *   <li>an entry of another kind is shown with its title as the site and is read-only here.</li>
 * </ul>
 */
final class LoginView {

    /** Characters of a token in its text form ("spm1:" and 103 base64url characters): all tokens have it. */
    static final String SAMPLE_TOKEN = TokenCodec.encode(new Token(KdfParameters.MINIMUM, new byte[Token.SALT_LENGTH],
            new byte[Token.SEED_LENGTH], PasswordPolicy.DEFAULT));

    /** Shown for an entry whose title is white space only (written by another implementation; writers trim). */
    static final String UNTITLED = "(untitled)";

    private LoginView() {
    }

    /** The view of an entry of format 7 (its reader rules were checked). */
    static StoredEntry view(UUID id, EntryV2 v2) {
        String title = v2.title().strip().isEmpty() ? UNTITLED : v2.title();
        EntryDraft draft = EntryDraft.stored(title, v2.urls().isEmpty() ? "" : v2.urls().getFirst().url(), v2.username(),
                v2.notes());
        List<Entry.Previous> history = new ArrayList<>();
        List<UUID> previousSecrets = new ArrayList<>();
        for (EntryV2.PasswordRef ref : v2.history()) {
            history.add(ref.token() != null ? Entry.Previous.of(token(ref.token())) : Entry.Previous.STORED);
            previousSecrets.add(ref.secret());
        }
        Token token = v2.token() == null ? null : token(v2.token());
        Entry entry = new Entry(id, draft, token, history, v2.created(), v2.updated());
        return new StoredEntry(entry, v2.secret(), previousSecrets, v2);
    }

    private static Token token(String text) {
        try {
            return TokenCodec.decode(text);
        } catch (InvalidTokenException e) {
            throw new IllegalArgumentException("invalid token", e); // checked by the reader rules before
        }
    }

    /** A new login (rev 1) from the old API. */
    static EntryV2 newLogin(EntryDraft draft, Token token, UUID secret, Instant now) {
        return new EntryV2(EntryV2.LOGIN, draft.site(), draft.username(), urls(List.of(), draft.url()),
                token == null ? null : TokenCodec.encode(token), secret, List.of(), draft.notes(), List.of(), List.of(),
                List.of(), false, null, false, null, 1, now, now, JsonValue.Obj.EMPTY, List.of());
    }

    /** {@code old} with the values of the draft; everything else kept. */
    static EntryV2 withDraft(EntryV2 old, EntryDraft draft, Instant now) {
        EntryV2 next = new EntryV2(old.kind(), draft.site(), draft.username(), urls(old.urls(), draft.url()), old.token(),
                old.secret(), old.history(), draft.notes(), old.fields(), old.attachments(), old.tags(), old.favorite(),
                old.expires(), old.reprompt(), old.trashed(), old.rev(), old.created(), old.updated(), old.ext(),
                old.crit());
        return revised(old, next, now);
    }

    /** The entry with another history (the same revision: {@link #revised} sets it). */
    static EntryV2 withHistory(EntryV2 old, List<EntryV2.PasswordRef> history) {
        return new EntryV2(old.kind(), old.title(), old.username(), old.urls(), old.token(), old.secret(), history,
                old.notes(), old.fields(), old.attachments(), old.tags(), old.favorite(), old.expires(), old.reprompt(),
                old.trashed(), old.rev(), old.created(), old.updated(), old.ext(), old.crit());
    }

    /** {@code old} with another current password and history (references); everything else kept. */
    static EntryV2 withPasswords(EntryV2 old, Token token, UUID secret, List<EntryV2.PasswordRef> history, Instant now) {
        EntryV2 next = new EntryV2(old.kind(), old.title(), old.username(), old.urls(),
                token == null ? null : TokenCodec.encode(token), secret, history, old.notes(), old.fields(),
                old.attachments(), old.tags(), old.favorite(), old.expires(), old.reprompt(), old.trashed(), old.rev(),
                old.created(), old.updated(), old.ext(), old.crit());
        return revised(old, next, now);
    }

    /** {@code old} moved to the trash at {@code trashed}, or restored from it (null); everything else kept (13.1). */
    static EntryV2 withTrashed(EntryV2 old, Instant trashed, Instant now) {
        EntryV2 next = new EntryV2(old.kind(), old.title(), old.username(), old.urls(), old.token(), old.secret(),
                old.history(), old.notes(), old.fields(), old.attachments(), old.tags(), old.favorite(), old.expires(),
                old.reprompt(), trashed, old.rev(), old.created(), old.updated(), old.ext(), old.crit());
        return revised(old, next, now);
    }

    /** {@code old} with other attachments (tests: attachments are not offered yet). */
    static EntryV2 withAttachments(EntryV2 old, List<UUID> attachments, Instant now) {
        EntryV2 next = new EntryV2(old.kind(), old.title(), old.username(), old.urls(), old.token(), old.secret(),
                old.history(), old.notes(), old.fields(), attachments, old.tags(), old.favorite(), old.expires(),
                old.reprompt(), old.trashed(), old.rev(), old.created(), old.updated(), old.ext(), old.crit());
        return revised(old, next, now);
    }

    /**
     * 9.8: the same content keeps {@code rev} and {@code updated}; changed content gets
     * {@code rev + 1} and {@code updated = now} (never earlier than it was).
     *
     * @throws IllegalArgumentException if {@code rev} is at its maximum
     */
    static EntryV2 revised(EntryV2 old, EntryV2 next, Instant now) {
        if (java.util.Arrays.equals(EntryV2Codec.encode(old), EntryV2Codec.encode(next))) {
            return old;
        }
        if (old.rev() >= EntryV2Codec.MAX_REV) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.ENTRY_CHANGED_TOO_OFTEN,
                    "The entry has been changed too often to be changed again");
        }
        Instant updated = now.isAfter(old.updated()) ? now : old.updated();
        return new EntryV2(next.kind(), next.title(), next.username(), next.urls(), next.token(), next.secret(),
                next.history(), next.notes(), next.fields(), next.attachments(), next.tags(), next.favorite(),
                next.expires(), next.reprompt(), next.trashed(), old.rev() + 1, next.created(), updated, next.ext(),
                next.crit());
    }

    /**
     * The URLs with {@code url} as the first: kept if it is the same; replaced (its {@code ext} kept)
     * if it changed; removed if {@code url} is empty and it is the only one; added if there was none.
     *
     * @throws IllegalArgumentException if {@code url} is empty and the entry has several websites: the
     *                                  next one would silently become the main website, and this API
     *                                  cannot show or edit the others
     */
    private static List<EntryV2.Url> urls(List<EntryV2.Url> old, String url) {
        List<EntryV2.Url> urls = new ArrayList<>(old);
        if (urls.isEmpty()) {
            if (!url.isEmpty()) {
                urls.add(new EntryV2.Url(url));
            }
        } else if (url.isEmpty()) {
            if (urls.size() > 1) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.URL_NOT_REMOVABLE,
                        "This entry has " + urls.size() + " websites, so its URL cannot be removed here: the next website"
                        + " would take its place. Change the URL instead, or edit the websites in a version of Hatchlock"
                        + " that shows all of them.", java.util.Map.of("count", urls.size()));
            }
            urls.removeFirst();
        } else if (!urls.getFirst().url().equals(url)) {
            EntryV2.Url first = urls.getFirst();
            urls.set(0, new EntryV2.Url(url, first.ext(), first.crit()));
        }
        return urls;
    }
}
