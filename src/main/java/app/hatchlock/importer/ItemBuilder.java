package app.hatchlock.importer;

import app.hatchlock.crypto.Utf8;
import app.hatchlock.importer.NotImported.What;
import app.hatchlock.importer.SecretJson.Node;
import app.hatchlock.importer.SecretJson.Str;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.message.Notice;
import app.hatchlock.otp.InvalidOtpException;
import app.hatchlock.otp.OtpUri;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.ImportItem;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The fields of one item of an export with entries of every kind (Proton Pass, 1Password), as they become
 * {@link FieldDraft}s within the limits of the vault, with the warnings and the summary lines of what is left out
 * or changed. Values longer than a field may hold are never cut: a long text becomes hidden, a long hidden value is
 * split into several fields, long notes go into hidden fields. Every secret is an owned {@code char[]}
 * ({@link #secret}), wiped by {@link #wipeUnless} unless the import item took it. Warnings name the item by its
 * position and title, never a value.
 */
class ItemBuilder {

    protected final int index;
    protected final List<Notice> warnings;
    protected String title = "";
    /** owned secret arrays of the item in progress; wiped unless the item takes them */
    protected final List<char[]> owned = new ArrayList<>();
    protected final List<FieldDraft> fields = new ArrayList<>();
    /** what of the item is not taken over (each kind once) */
    protected final Set<What> lost = new LinkedHashSet<>();

    ItemBuilder(List<Notice> warnings, int index) {
        this.warnings = warnings;
        this.index = index;
    }

    /** Whether another warning is kept: a reader that caps the warnings of a file counts the others instead. */
    protected boolean takesWarning() {
        return true;
    }

    final void warn(Code code, String what) {
        warn(code, what, Map.of());
    }

    /** A warning about this item: {@code item} and {@code title} and {@code data}. */
    final void warn(Code code, String what, Map<String, Object> data) {
        if (!takesWarning()) {
            return;
        }
        Map<String, Object> all = new LinkedHashMap<>(BitwardenJson.whereData(index, title));
        all.putAll(data);
        warnings.add(Notice.of(code, BitwardenJson.where(index, title) + ": " + what, all));
    }

    /** Wipes every owned array that {@code item} does not own (all of them if there is no item). */
    final void wipeUnless(ImportItem item) {
        for (char[] chars : owned) {
            if (!takenBy(item, chars)) {
                Arrays.fill(chars, '\0');
            }
        }
    }

    // ---- fields

    final void text(String label, String role, String value) {
        if (value != null && !value.isBlank()) {
            addText(label, role, value.strip(), FieldDraft.TEXT);
        }
    }

    final void hidden(String label, String role, Node value) {
        char[] secret = secret(value);
        if (secret != null && secret.length > 0) {
            addHidden(label, role, secret);
        }
    }

    /** A date ({@code YYYY-MM-DD} or {@code YYYY-MM}, also with a time: the day is taken), as text if it is none. */
    final void date(String label, String role, String value) {
        if (value != null && !value.isBlank()) {
            addText(label, role, value.strip(), FieldDraft.DATE);
        }
    }

    /** Whether a one-time code was added or reported; an invalid one is left out with a warning. */
    final boolean totp(String label, Node value) {
        return totp(label, secret(value));
    }

    /**
     * Whether a one-time code was added or reported, from its value ({@code otpauth://} URI or base32 key); not
     * modified, the caller wipes it (or it is one of {@link #owned}).
     */
    final boolean totp(String label, char[] secret) {
        if (secret == null || secret.length == 0) {
            return false;
        }
        String name = label(label);
        byte[] utf8 = app.hatchlock.crypto.Secret.encodeUtf8(secret);
        byte[] uri = null;
        try {
            uri = OtpUri.normalise(utf8);
            char[] chars = Utf8.decode(uri);
            owned.add(chars);
            fields.add(FieldDraft.totp(name, "", chars));
            return true;
        } catch (InvalidOtpException e) {
            warn(Code.ITEM_OTP_INVALID, "the one-time code \"" + BitwardenJson.shown(name, 40)
                    + "\" not imported: " + lower(e.getMessage()),
                    Map.of("label", BitwardenJson.shown(name, 40), "cause", Coded.nested(e)));
            lost.add(BitwardenJson.INVALID_TOTP);
            return true; // reported: no empty field in its place
        } catch (Utf8.InvalidUtf8Exception e) {
            warn(Code.ITEM_OTP_INVALID, "the one-time code \"" + BitwardenJson.shown(name, 40) + "\" not imported",
                    Map.of("label", BitwardenJson.shown(name, 40)));
            lost.add(BitwardenJson.INVALID_TOTP);
            return true;
        } finally {
            Arrays.fill(utf8, (byte) 0);
            if (uri != null) {
                Arrays.fill(uri, (byte) 0);
            }
        }
    }

    final String label(String label) {
        String stripped = label == null ? "" : label.strip();
        if (stripped.length() > BitwardenJson.MAX_LABEL) {
            warn(Code.ITEM_LABEL_SHORTENED, "a field label shortened to " + BitwardenJson.MAX_LABEL + " characters",
                    Map.of("max", BitwardenJson.MAX_LABEL));
            lost.add(BitwardenJson.SHORTENED);
            return BitwardenJson.truncate(stripped, BitwardenJson.MAX_LABEL).strip();
        }
        return stripped;
    }

    final void addText(String label, String role, String value, String kind) {
        String name = label(label);
        if (kind.equals(FieldDraft.DATE)) {
            String day = value.length() > 10 && BitwardenJson.validDate(value.substring(0, 10))
                    ? value.substring(0, 10) : value;
            if (BitwardenJson.validDate(day)) {
                fields.add(FieldDraft.date(name, role, day));
                return;
            }
            role = ""; // a value that is no date keeps no date role
        }
        if (value.length() <= BitwardenJson.MAX_TEXT) {
            fields.add(FieldDraft.text(name, role, value));
            return;
        }
        warn(Code.ITEM_TEXT_AS_HIDDEN, "the value of the field \"" + BitwardenJson.shown(name, 40)
                + "\" is longer than " + BitwardenJson.MAX_TEXT + " characters, imported as hidden",
                Map.of("label", BitwardenJson.shown(name, 40), "max", BitwardenJson.MAX_TEXT));
        char[] chars = value.toCharArray();
        owned.add(chars);
        addHidden(name, "", chars);
    }

    /** A hidden value; one longer than a hidden value may be is split into several fields, nothing lost. */
    final void addHidden(String label, String role, char[] value) {
        String name = label(label);
        if (role.equals("note.body") ? BitwardenJson.utf8Length(value) <= BitwardenJson.MAX_NOTE_BODY_BYTES
                : value.length <= BitwardenJson.MAX_HIDDEN) {
            fields.add(FieldDraft.hidden(name, role, value));
            return;
        }
        warn(Code.ITEM_HIDDEN_SPLIT, "the value of the field \"" + BitwardenJson.shown(name, 40)
                + "\" is longer than " + BitwardenJson.MAX_HIDDEN + " characters, split into several hidden fields",
                Map.of("label", BitwardenJson.shown(name, 40), "max", BitwardenJson.MAX_HIDDEN));
        split(name, value);
    }

    final void split(String name, char[] value) {
        int part = 1;
        for (int from = 0; from < value.length; part++) {
            int to = Math.min(value.length, from + BitwardenJson.MAX_HIDDEN);
            if (to < value.length && Character.isHighSurrogate(value[to - 1])) {
                to--;
            }
            char[] piece = Arrays.copyOfRange(value, from, to);
            owned.add(piece);
            String partLabel = part == 1 ? name
                    : BitwardenJson.truncate(name, BitwardenJson.MAX_LABEL - 6).strip() + " (" + part + ")";
            fields.add(FieldDraft.hidden(partLabel, "", piece));
            from = to;
        }
    }

    /**
     * The text of a secure note as the secret body of the note (a hidden field with role {@code note.body}), first
     * among the fields; longer than a body may be, hidden fields "Notes".
     */
    final void secretNote(char[] chars) {
        if (BitwardenJson.utf8Length(chars) <= BitwardenJson.MAX_NOTE_BODY_BYTES) {
            fields.addFirst(FieldDraft.hidden("Note", "note.body", chars));
            return;
        }
        warn(Code.ITEM_NOTES_AS_FIELDS, "the notes are longer than " + BitwardenJson.MAX_NOTE_BODY_BYTES
                + " characters, imported as hidden fields \"Notes\"", Map.of("max", BitwardenJson.MAX_NOTE_BODY_BYTES));
        int before = fields.size();
        split("Notes", chars);
        List<FieldDraft> parts = new ArrayList<>(fields.subList(before, fields.size()));
        fields.subList(before, fields.size()).clear();
        fields.addAll(0, parts);
    }

    /** Notes longer than the notes of an entry may be: the secret body of a note, or hidden fields. */
    final void longNotes(char[] chars, String kind) {
        if (kind.equals(EntryContent.NOTE) && BitwardenJson.utf8Length(chars) <= BitwardenJson.MAX_NOTE_BODY_BYTES) {
            warn(Code.ITEM_NOTES_AS_BODY, "the notes are longer than " + BitwardenJson.MAX_NOTES
                    + " characters, imported as the secret body of the note", Map.of("max", BitwardenJson.MAX_NOTES));
            fields.addFirst(FieldDraft.hidden("Note", "note.body", chars));
            return;
        }
        warn(Code.ITEM_NOTES_AS_FIELDS, "the notes are longer than " + BitwardenJson.MAX_NOTES
                + " characters, imported as hidden fields \"Notes\"", Map.of("max", BitwardenJson.MAX_NOTES));
        split("Notes", chars);
    }

    /** The fields beyond the limit of an entry left out, with a warning (their secrets are wiped with owned). */
    final void limitFields() {
        if (fields.size() > BitwardenJson.MAX_FIELDS) {
            warn(Code.ITEM_FIELDS_BEYOND, (fields.size() - BitwardenJson.MAX_FIELDS) + " field(s) beyond the "
                    + BitwardenJson.MAX_FIELDS + " an entry may have not imported",
                    Map.of("count", fields.size() - BitwardenJson.MAX_FIELDS, "max", BitwardenJson.MAX_FIELDS));
            lost.add(BitwardenJson.MANY_FIELDS);
            fields.subList(BitwardenJson.MAX_FIELDS, fields.size()).clear();
        }
    }

    final String clip(String value, int max, String what) {
        if (value.length() <= max) {
            return value;
        }
        warn(Code.ITEM_SHORTENED, what + " shortened to " + max + " characters",
                Map.of("what", what.equals("the title") ? "title" : "username", "max", max));
        lost.add(BitwardenJson.SHORTENED);
        return BitwardenJson.truncate(value, max).strip();
    }

    // ---- websites and tags

    /** The websites, in order, each once: empty ones dropped, too long ones and those beyond the limit reported. */
    final List<String> urls(List<String> candidates) {
        List<String> urls = new ArrayList<>();
        for (String url : new LinkedHashSet<>(candidates)) {
            if (url.isEmpty()) {
                continue;
            }
            if (url.length() > BitwardenJson.MAX_URL) {
                warn(Code.ITEM_URL_TOO_LONG, "a website longer than " + BitwardenJson.MAX_URL
                        + " characters not imported", Map.of("max", BitwardenJson.MAX_URL));
                lost.add(BitwardenJson.LONG_URL);
            } else if (urls.size() == BitwardenJson.MAX_URLS) {
                warn(Code.ITEM_URLS_BEYOND, "websites beyond " + BitwardenJson.MAX_URLS + " not imported",
                        Map.of("max", BitwardenJson.MAX_URLS));
                lost.add(BitwardenJson.MANY_URLS);
                break;
            } else {
                urls.add(url);
            }
        }
        return urls;
    }

    /** Names (a vault, a folder, a tag) as the tags of the entry: each once, shortened to fit, at most 20. */
    final List<String> tags(List<String> names) {
        Set<String> seen = new HashSet<>();
        List<String> tags = new ArrayList<>();
        for (String name : names) {
            String tag = BitwardenJson.tagText(name);
            if (tag.length() > BitwardenJson.MAX_TAG) {
                warn(Code.ITEM_TAG_SHORTENED, "a tag shortened to " + BitwardenJson.MAX_TAG + " characters",
                        Map.of("max", BitwardenJson.MAX_TAG));
                lost.add(BitwardenJson.SHORTENED);
                tag = BitwardenJson.truncate(tag, BitwardenJson.MAX_TAG).strip();
            }
            if (tag.isEmpty() || !seen.add(Normalizer.normalize(tag, Normalizer.Form.NFC).toLowerCase(Locale.ROOT))) {
                continue;
            }
            if (tags.size() == BitwardenJson.MAX_TAGS) {
                warn(Code.ITEM_TAGS_BEYOND, "tags beyond " + BitwardenJson.MAX_TAGS + " not imported",
                        Map.of("max", BitwardenJson.MAX_TAGS));
                lost.add(BitwardenJson.MANY_TAGS);
                break;
            }
            tags.add(tag);
        }
        return tags;
    }

    // ---- secrets

    /** An owned copy of a string value, wiped with the item unless the item takes it; null if absent. */
    final char[] secret(Node node) {
        if (node instanceof Str(char[] chars)) {
            char[] copy = chars.clone();
            owned.add(copy);
            return copy;
        }
        return null;
    }

    /** Whether {@code item} owns {@code chars} (the same array); false if there is no item. */
    static boolean takenBy(ImportItem item, char[] chars) {
        if (item == null) {
            return false;
        }
        if (item.password() == chars) {
            return true;
        }
        for (char[] previous : item.history()) {
            if (previous == chars) {
                return true;
            }
        }
        for (FieldDraft field : item.fields()) {
            if (field.secret() == chars) {
                return true;
            }
        }
        return false;
    }

    static String lower(String message) {
        return message.isEmpty() ? message : Character.toLowerCase(message.charAt(0)) + message.substring(1);
    }

    static String stripped(String text) {
        return text == null ? "" : text.strip();
    }
}
