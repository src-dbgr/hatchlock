package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Arr;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.function.UnaryOperator;

/** What the merge reads of an entry: references (format 7, 10.1 and 14.5), tokens, read-only. */
final class EntryRefs {

    private static final Set<String> KNOWN_KINDS = Set.of("login", "note", "card", "identity", "other");

    private EntryRefs() {
    }

    static long rev(Obj entry) {
        return Json.integer(entry.get("rev"));
    }

    /** The secret references in the order of 10.1: {@code secret}, history, then each field's {@code secret} and {@code secrets}. */
    static List<String> secrets(Obj entry) {
        List<String> out = new ArrayList<>();
        mapSecrets(entry, id -> {
            out.add(id);
            return id;
        });
        return out;
    }

    /** The entry with every secret reference replaced by {@code f}. */
    static Obj mapSecrets(Obj entry, UnaryOperator<String> f) {
        Obj out = entry;
        if (entry.get("secret") instanceof Str(String id)) {
            out = Json.with(out, "secret", new Str(f.apply(id)));
        }
        if (entry.has("history")) {
            List<JsonValue> items = new ArrayList<>();
            for (JsonValue item : Json.items(entry.get("history"))) {
                Obj h = (Obj) item;
                items.add(h.get("secret") instanceof Str(String id) ? Json.with(h, "secret", new Str(f.apply(id))) : h);
            }
            out = Json.with(out, "history", new Arr(items));
        }
        if (entry.has("fields")) {
            List<JsonValue> fields = new ArrayList<>();
            for (JsonValue item : Json.items(entry.get("fields"))) {
                Obj field = (Obj) item;
                if (field.get("secret") instanceof Str(String id)) {
                    field = Json.with(field, "secret", new Str(f.apply(id)));
                }
                if (field.get("secrets") instanceof Arr(List<JsonValue> ids)) {
                    List<JsonValue> mapped = new ArrayList<>();
                    for (JsonValue id : ids) {
                        mapped.add(new Str(f.apply(Json.str(id))));
                    }
                    field = Json.with(field, "secrets", new Arr(mapped));
                }
                fields.add(field);
            }
            out = Json.with(out, "fields", new Arr(fields));
        }
        return out;
    }

    static List<String> attachments(Obj entry) {
        List<String> out = new ArrayList<>();
        for (JsonValue item : Json.items(entry.get("attachments"))) {
            out.add(Json.str(((Obj) item).get("id")));
        }
        return out;
    }

    /** Read-only for format 7 (12, rule 3): an unknown kind or a non-empty {@code crit} on the entry, a field or a URL. */
    static boolean readOnly(Obj entry) {
        if (!KNOWN_KINDS.contains(Json.str(entry.get("kind"))) || nonEmptyCrit(entry)) {
            return true;
        }
        for (String list : List.of("fields", "urls")) {
            for (JsonValue item : Json.items(entry.get(list))) {
                if (nonEmptyCrit((Obj) item)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean nonEmptyCrit(Obj obj) {
        return !Json.items(obj.get("crit")).isEmpty();
    }

    /** The token texts of the entry: {@code token} and those of the history. */
    static List<String> tokens(Obj entry) {
        List<String> out = new ArrayList<>();
        if (entry.get("token") instanceof Str(String text)) {
            out.add(text);
        }
        for (JsonValue item : Json.items(entry.get("history"))) {
            if (((Obj) item).get("token") instanceof Str(String text)) {
                out.add(text);
            }
        }
        return out;
    }

    /** {@code salt/m/t/p} of a token text (format 7, section 17), or null if it does not decode. */
    static String tokenParameters(String text) {
        if (!text.startsWith("spm1:")) {
            return null;
        }
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(text.substring(5));
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (raw.length != 77 || raw[0] != 1) {
            return null;
        }
        long m = ((raw[1] & 0xffL) << 24) | ((raw[2] & 0xff) << 16) | ((raw[3] & 0xff) << 8) | (raw[4] & 0xff);
        int t = raw[5] & 0xff;
        int p = raw[6] & 0xff;
        String salt = HexFormat.of().formatHex(raw, 7, 39);
        return salt + "/" + m + "/" + t + "/" + p;
    }
}
