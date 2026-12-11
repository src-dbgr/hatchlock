package app.hatchlock.bridge.relay;

/**
 * Whether a frame of an instance is one well-formed JSON object in UTF-8, checked in place: no value is decoded,
 * copied or kept, so the frame with {@code K_p} (the {@code paired} answer) is looked at only as bytes. The relay
 * wraps every frame of an instance into a message of its own ({@link Relay}); a frame that is not valid JSON would
 * make the browser end the whole port, and with it every other instance's session, so such a frame ends the attach
 * of its own instance instead.
 */
final class JsonShape {

    /** More levels of nesting are refused (the bridge's messages have at most three). */
    static final int MAX_DEPTH = 32;

    private final byte[] bytes;
    private final int end;
    private int at;

    private JsonShape(byte[] bytes, int from, int end) {
        this.bytes = bytes;
        this.at = from;
        this.end = end;
    }

    /** True for exactly one JSON object, optionally surrounded by JSON whitespace, in well-formed UTF-8. */
    static boolean isObject(byte[] bytes) {
        return isObject(bytes, 0, bytes.length);
    }

    /** As {@link #isObject(byte[])} for the bytes from {@code from} (inclusive) to {@code end} (exclusive). */
    static boolean isObject(byte[] bytes, int from, int end) {
        if (from < 0 || end > bytes.length || from > end) {
            return false;
        }
        JsonShape shape = new JsonShape(bytes, from, end);
        try {
            shape.space();
            if (shape.peek() != '{' || !shape.value(0)) {
                return false;
            }
            shape.space();
            return shape.at == end;
        } catch (ArrayIndexOutOfBoundsException e) {
            return false;
        }
    }

    private int peek() {
        return at < end ? bytes[at] & 0xff : -1;
    }

    private void space() {
        while (at < end) {
            int c = bytes[at] & 0xff;
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                return;
            }
            at++;
        }
    }

    private boolean value(int depth) {
        if (depth >= MAX_DEPTH) {
            return false;
        }
        return switch (peek()) {
            case '{' -> object(depth + 1);
            case '[' -> array(depth + 1);
            case '"' -> string();
            case 't' -> literal("true");
            case 'f' -> literal("false");
            case 'n' -> literal("null");
            default -> number();
        };
    }

    private boolean object(int depth) {
        at++; // {
        space();
        if (peek() == '}') {
            at++;
            return true;
        }
        while (true) {
            space();
            if (peek() != '"' || !string()) {
                return false;
            }
            space();
            if (peek() != ':') {
                return false;
            }
            at++;
            space();
            if (!value(depth)) {
                return false;
            }
            space();
            int c = peek();
            at++;
            if (c == '}') {
                return true;
            }
            if (c != ',') {
                return false;
            }
        }
    }

    private boolean array(int depth) {
        at++; // [
        space();
        if (peek() == ']') {
            at++;
            return true;
        }
        while (true) {
            space();
            if (!value(depth)) {
                return false;
            }
            space();
            int c = peek();
            at++;
            if (c == ']') {
                return true;
            }
            if (c != ',') {
                return false;
            }
        }
    }

    private boolean literal(String word) {
        for (int i = 0; i < word.length(); i++) {
            if (peek() != word.charAt(i)) {
                return false;
            }
            at++;
        }
        return true;
    }

    private boolean number() {
        if (peek() == '-') {
            at++;
        }
        if (peek() == '0') {
            at++;
        } else if (digits() == 0) {
            return false;
        }
        if (peek() == '.') {
            at++;
            if (digits() == 0) {
                return false;
            }
        }
        if (peek() == 'e' || peek() == 'E') {
            at++;
            if (peek() == '+' || peek() == '-') {
                at++;
            }
            return digits() > 0;
        }
        return true;
    }

    private int digits() {
        int n = 0;
        while (peek() >= '0' && peek() <= '9') {
            at++;
            n++;
        }
        return n;
    }

    /** A string: no control character, valid escapes, well-formed UTF-8 (no overlong form, no surrogate). */
    private boolean string() {
        at++; // "
        while (true) {
            int c = peek();
            if (c < 0 || c < 0x20) {
                return false;
            }
            at++;
            if (c == '"') {
                return true;
            }
            if (c == '\\') {
                int e = peek();
                at++;
                if (e == 'u') {
                    for (int i = 0; i < 4; i++) {
                        if (Character.digit(peek(), 16) < 0) {
                            return false;
                        }
                        at++;
                    }
                } else if ("\"\\/bfnrt".indexOf(e) < 0 || e < 0) {
                    return false;
                }
            } else if (c >= 0x80 && !utf8(c)) {
                return false;
            }
        }
    }

    /** The continuation bytes of a UTF-8 sequence whose lead byte {@code lead} was just read. */
    private boolean utf8(int lead) {
        int more;
        int min;
        int lowest = 0x80;
        int highest = 0xbf;
        if (lead >= 0xc2 && lead <= 0xdf) {
            more = 1;
        } else if (lead >= 0xe0 && lead <= 0xef) {
            more = 2;
            if (lead == 0xe0) {
                lowest = 0xa0; // no overlong form
            } else if (lead == 0xed) {
                highest = 0x9f; // no surrogate
            }
        } else if (lead >= 0xf0 && lead <= 0xf4) {
            more = 3;
            if (lead == 0xf0) {
                lowest = 0x90;
            } else if (lead == 0xf4) {
                highest = 0x8f; // nothing past U+10FFFF
            }
        } else {
            return false;
        }
        for (int i = 0; i < more; i++) {
            int c = peek();
            min = i == 0 ? lowest : 0x80;
            int max = i == 0 ? highest : 0xbf;
            if (c < min || c > max) {
                return false;
            }
            at++;
        }
        return true;
    }
}
