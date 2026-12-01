package app.hatchlock.password;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;

/**
 * Character classes a password can be built from.
 * <p>
 * <b>Frozen for token format v1:</b> the characters, their order, the order of
 * the constants and the bits define which password a token yields. Changing any
 * of them changes every derived password. Add new classes only with new bits.
 */
public enum CharacterClass {

    LOWERCASE('l', 0b0001, "abcdefghijklmnopqrstuvwxyz"),
    UPPERCASE('u', 0b0010, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    DIGITS('d', 0b0100, "0123456789"),
    /** Printable ASCII symbols without quotes, backslash, backtick and space. */
    SYMBOLS('s', 0b1000, "!#$%&()*+,-./:;<=>?@[]^_{|}~");

    private final char shortcut;
    private final int bit;
    private final String characters;

    CharacterClass(char shortcut, int bit, String characters) {
        this.shortcut = shortcut;
        this.bit = bit;
        this.characters = characters;
    }

    /** Single letter used on the command line, e.g. "luds". */
    public char shortcut() {
        return shortcut;
    }

    /** Bit used in the token format. */
    public int bit() {
        return bit;
    }

    public String characters() {
        return characters;
    }

    public int size() {
        return characters.length();
    }

    public boolean contains(char c) {
        return characters.indexOf(c) >= 0;
    }

    /**
     * Parses shortcuts such as "luds" (case-insensitive, any order).
     *
     * @throws IllegalArgumentException for unknown letters
     */
    public static Set<CharacterClass> parse(String shortcuts) {
        Set<CharacterClass> classes = EnumSet.noneOf(CharacterClass.class);
        for (char c : shortcuts.toLowerCase(Locale.ROOT).toCharArray()) {
            classes.add(Arrays.stream(values())
                    .filter(characterClass -> characterClass.shortcut == c)
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown character class '" + c + "'")));
        }
        return classes;
    }

    /** The shortcuts of the given classes in declaration order, e.g. "luds". */
    public static String shortcuts(Set<CharacterClass> classes) {
        StringBuilder result = new StringBuilder();
        for (CharacterClass characterClass : values()) {
            if (classes.contains(characterClass)) {
                result.append(characterClass.shortcut);
            }
        }
        return result.toString();
    }
}
