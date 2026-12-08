package app.hatchlock.vault;

import app.hatchlock.password.Password;

import java.util.List;
import java.util.Objects;

/**
 * What an export writes of an entry beyond its login view ({@link Entry}): its kind, whether it has a
 * password, and its other fields with their values, hidden values included (an export asks for the
 * master first). Every value is a {@link Password}, never a String; {@link #close()} wipes them all.
 *
 * @param kind        the entry kind of format 7 ({@code login}, {@code note}, {@code card}, {@code identity},
 *                    {@code other} or a kind of a later version)
 * @param hasPassword whether {@link VaultService#password} gives a password for the entry
 * @param fields      the other fields in the order of the entry
 * @param skipped     the labels of values that could not be opened (a damaged secret record): left out, so that
 *                    one damaged value never fails a whole export
 */
public record EntryExport(String kind, boolean hasPassword, List<Field> fields,
                          List<String> skipped) implements AutoCloseable {

    /** A field with its label, field kind ({@code text}, {@code hidden}, {@code totp}, {@code date} or later), role ({@code ""} if none) and value. */
    public record Field(String label, String kind, String role, Password value) {

        public Field {
            Objects.requireNonNull(label, "label");
            Objects.requireNonNull(kind, "kind");
            role = role == null ? "" : role;
            Objects.requireNonNull(value, "value");
        }

        public Field(String label, String kind, Password value) {
            this(label, kind, "", value);
        }
    }

    public EntryExport {
        Objects.requireNonNull(kind, "kind");
        fields = List.copyOf(fields);
        skipped = List.copyOf(skipped);
    }

    /** A login with nothing beyond the login view. */
    public static EntryExport login() {
        return new EntryExport(EntryV2.LOGIN, true, List.of(), List.of());
    }

    @Override
    public void close() {
        fields.forEach(field -> field.value().close());
    }
}
