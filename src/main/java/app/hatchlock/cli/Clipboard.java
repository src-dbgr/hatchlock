package app.hatchlock.cli;

/**
 * The clipboard of the desktop, for {@code hatch get --copy}. Text goes in and out as
 * {@code char[]}, never as a {@link String}.
 */
public interface Clipboard {

    /**
     * Puts the text on the clipboard. The array is not modified; the caller wipes it.
     *
     * @throws IllegalStateException if the clipboard cannot be written
     */
    void write(char[] text);

    /**
     * The text on the clipboard; the caller wipes it.
     *
     * @return null if the clipboard cannot be read
     */
    char[] read();

    /** Empties the clipboard, as far as the platform allows. */
    void clear();
}
