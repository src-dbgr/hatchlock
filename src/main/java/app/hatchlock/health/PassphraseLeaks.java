package app.hatchlock.health;

import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;

import java.io.UncheckedIOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Map;

/**
 * The leak check of a new master or export passphrase against a downloaded Pwned Passwords file (DESIGN.md
 * 6.2): a passphrase found in the file is refused, however long it is. The lookup is {@link BreachList#count}, on
 * the passphrase's UTF-8 bytes as the caller holds them (never a {@link String}); nothing goes over the network.
 */
public final class PassphraseLeaks {

    private PassphraseLeaks() {
    }

    /**
     * The result of {@link #check(String, byte[])} for a passphrase that is not refused.
     *
     * @param checked true if the file was searched (and the passphrase not found)
     * @param problem why the file could not be used ({@code BREACH_FILE_INVALID}'s {@code problem}), or null
     */
    public record Outcome(boolean checked, String problem) {
        static final Outcome CHECKED = new Outcome(true, null);
    }

    /**
     * Refuses the passphrase if the list has it.
     *
     * @param utf8 the passphrase as UTF-8; not modified, the caller wipes it
     * @throws InvalidInputException {@link Code#PASSPHRASE_BREACHED} with {@code count}, the times it was seen
     * @throws UncheckedIOException  if the file cannot be read
     */
    public static void requireNotLeaked(BreachList list, byte[] utf8) {
        long count = list.count(utf8);
        if (count > 0) {
            throw new InvalidInputException(Code.PASSPHRASE_BREACHED, "Too weak: this passphrase was found " + count
                    + " times in leaked passwords (your Pwned Passwords file). Choose another one - several random words"
                    + " are best. Nothing was changed.", Map.of("count", count));
        }
    }

    /**
     * Checks the passphrase against the file at {@code path} (the web app sends the file it remembers). A file that
     * cannot be used does not block: the answer says the check was skipped and why.
     *
     * @param utf8 the passphrase as UTF-8; not modified, the caller wipes it
     * @throws InvalidInputException {@link Code#PASSPHRASE_BREACHED} if the file has it
     */
    public static Outcome check(String path, byte[] utf8) {
        Path file;
        try {
            file = Path.of(path.strip());
        } catch (InvalidPathException e) {
            return new Outcome(false, "path");
        }
        BreachList list;
        try {
            list = BreachList.open(file);
        } catch (InvalidInputException e) {
            return new Outcome(false, String.valueOf(e.data().getOrDefault("problem", "format")));
        } catch (UncheckedIOException e) {
            return new Outcome(false, "unreadable");
        }
        try (list) {
            requireNotLeaked(list, utf8);
            return Outcome.CHECKED;
        } catch (UncheckedIOException e) {
            return new Outcome(false, "unreadable");
        }
    }
}
