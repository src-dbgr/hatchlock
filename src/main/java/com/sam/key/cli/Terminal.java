package com.sam.key.cli;

/**
 * Input and output of the command line interface. Separated from the dialog
 * logic so the dialogs can be tested with scripted input.
 */
public interface Terminal {

    /**
     * @return the entered line, never null
     * @throws EndOfInputException if the input is closed
     */
    String readLine(String prompt);

    /**
     * Reads without echo where possible. The caller wipes the returned array.
     *
     * @throws EndOfInputException if the input is closed
     */
    char[] readSecret(String prompt);

    void info(String message);

    void warning(String message);

    void error(String message);

    /**
     * Shows a password. If {@code masked}, it is printed invisibly (same foreground
     * and background colour) and can only be revealed by selecting it.
     */
    void secret(String label, String value, boolean masked);

    final class EndOfInputException extends RuntimeException {
        public EndOfInputException() {
            super("No more input");
        }
    }
}
