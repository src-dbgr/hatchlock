package app.hatchlock.password;

import java.util.Arrays;

/**
 * A generated password. Kept as {@code char[]} (never as {@link String}) so it can be
 * wiped once it has been shown; use with try-with-resources.
 */
public final class Password implements AutoCloseable {

    private final char[] characters;

    /** Takes ownership of the array. */
    public Password(char[] characters) {
        this.characters = characters;
    }

    /** Direct access, without a copy. Callers must not keep a reference. */
    public char[] characters() {
        return characters;
    }

    public int length() {
        return characters.length;
    }

    /** Constant-time comparison, e.g. for tests. */
    public boolean matches(char[] other) {
        if (other.length != characters.length) {
            return false;
        }
        int difference = 0;
        for (int i = 0; i < characters.length; i++) {
            difference |= characters[i] ^ other[i];
        }
        return difference == 0;
    }

    @Override
    public void close() {
        Arrays.fill(characters, '\0');
    }

    /** Never print the password by accident, e.g. in a log statement or an exception. */
    @Override
    public String toString() {
        return "Password[***]";
    }
}
