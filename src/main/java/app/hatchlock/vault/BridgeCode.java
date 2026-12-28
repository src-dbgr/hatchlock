package app.hatchlock.vault;

import app.hatchlock.password.Password;

import java.util.Objects;

/**
 * A one-time code for the browser bridge: its digits in an owned array (never a {@link String}) and the period of
 * its field in seconds, read in one decryption of the field. Closing it wipes the digits.
 */
public record BridgeCode(Password digits, int period) implements AutoCloseable {

    public BridgeCode {
        Objects.requireNonNull(digits, "digits");
        if (period < 1) {
            throw new IllegalArgumentException("period");
        }
    }

    @Override
    public void close() {
        digits.close();
    }
}
