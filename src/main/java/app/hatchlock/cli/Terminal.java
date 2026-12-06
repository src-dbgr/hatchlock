package app.hatchlock.cli;

/**
 * Input and output of the command line interface. Separated from the dialog
 * logic so the dialogs can be tested with scripted input.
 */
public interface Terminal {

    /**
     * @return the entered line without surrounding whitespace, never null
     * @throws EndOfInputException if the input is closed
     */
    String readLine(String prompt);

    /**
     * Reads without echo where possible and exactly as typed (no trimming).
     * The caller wipes the returned array.
     *
     * @throws EndOfInputException if the input is closed
     */
    char[] readSecret(String prompt);

    void info(String message);

    void warning(String message);

    void error(String message);

    /**
     * A hint beside the output, on standard error, so that a script that reads the output is not
     * disturbed (e.g. that a vault is read-only).
     */
    default void note(String message) {
        warning(message);
    }

    /**
     * Shows a password without converting it to a {@link String}. If {@code masked},
     * it is printed invisibly (same foreground and background colour) and can only
     * be revealed by selecting it. The array is not modified.
     */
    void secret(String label, char[] value, boolean masked);

    final class EndOfInputException extends RuntimeException {
        public EndOfInputException() {
            super("No more input");
        }
    }
}
