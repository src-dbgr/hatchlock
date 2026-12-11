package app.hatchlock.otp;

import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;

import java.util.Map;

/**
 * A one-time code value that breaks the rules of docs/vault-format-7.md, section 11. The message
 * says what is wrong for the user and never contains the key; the {@link Code} (an {@code OTP_...}
 * code of docs/API.md) says the same for the web app.
 */
public final class InvalidOtpException extends InvalidInputException {

    public InvalidOtpException(Code code, String message) {
        super(code, message);
    }

    public InvalidOtpException(Code code, String message, Map<String, Object> data) {
        super(code, message, data);
    }
}
