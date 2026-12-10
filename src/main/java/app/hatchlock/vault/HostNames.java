package app.hatchlock.vault;

import com.ibm.icu.text.IDNA;

import java.io.ByteArrayOutputStream;
import java.util.EnumSet;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The host parser of the WHATWG URL Standard for the special schemes {@code http} and {@code https}:
 * an IPv6 literal in brackets, an IPv4 address in any of the forms the standard accepts
 * ({@code 0x7f.1} is {@code 127.0.0.1}), or a domain converted to ASCII with "domain to ASCII".
 * The result is the host as a browser serialises it: {@code [::1]}, {@code 127.0.0.1},
 * {@code xn--fa-hia.de}. Comparing these strings compares hosts as the browser does.
 * <p>
 * "Domain to ASCII" is UTS 46 with non-transitional processing, {@code CheckBidi} and
 * {@code CheckJoiners} on, {@code CheckHyphens}, {@code UseSTD3ASCIIRules} and
 * {@code VerifyDnsLength} off. ICU4J implements it; ICU always checks hyphens and lengths, so exactly
 * the errors of those two switched-off checks are ignored ({@link #IGNORED}). Any other error makes
 * the host invalid. {@link java.net.IDN} (IDNA2003) is not used: it maps {@code faß.de} to
 * {@code fass.de}, where browsers produce {@code xn--fa-hia.de}.
 */
final class HostNames {

    /** UTS 46 with the URL Standard's switches (USE_STD3_RULES not set). */
    private static final IDNA UTS46 = IDNA.getUTS46Instance(
            IDNA.NONTRANSITIONAL_TO_ASCII | IDNA.CHECK_BIDI | IDNA.CHECK_CONTEXTJ);

    /** The errors ICU reports for checks the URL Standard switches off: CheckHyphens and VerifyDnsLength. */
    static final Set<IDNA.Error> IGNORED = EnumSet.of(
            IDNA.Error.HYPHEN_3_4, IDNA.Error.LEADING_HYPHEN, IDNA.Error.TRAILING_HYPHEN, // CheckHyphens = false
            IDNA.Error.LABEL_TOO_LONG, IDNA.Error.DOMAIN_NAME_TOO_LONG, IDNA.Error.EMPTY_LABEL); // VerifyDnsLength = false

    private HostNames() {
    }

    /**
     * The host of an {@code http} or {@code https} URL as the URL Standard parses and serialises it, or
     * null if it is not a valid host (the URL would not parse).
     *
     * @param input the host part of the URL (between the authority's {@code @} and the port), not empty
     */
    static String canonical(String input) {
        if (input.isEmpty()) {
            return null;
        }
        if (input.charAt(0) == '[') {
            if (input.length() < 2 || input.charAt(input.length() - 1) != ']') {
                return null;
            }
            int[] pieces = ipv6(input, 1, input.length() - 1);
            return pieces == null ? null : serializeIpv6(pieces);
        }
        String domain = input.indexOf('%') < 0 ? input : percentDecode(input);
        String ascii = domainToAscii(domain);
        if (ascii == null || ascii.isEmpty()) {
            return null;
        }
        for (int i = 0; i < ascii.length(); i++) {
            if (forbiddenDomainCodePoint(ascii.charAt(i))) {
                return null;
            }
        }
        if (endsInANumber(ascii)) {
            long ipv4 = ipv4(ascii);
            return ipv4 < 0 ? null : serializeIpv4(ipv4);
        }
        return ascii;
    }

    /** Whether {@code host} (canonical) is an IP address: an IPv6 literal or an IPv4 address. */
    static boolean isIpAddress(String host) {
        if (host.startsWith("[")) {
            return true;
        }
        // a canonical domain never ends in a number (that would have been parsed as IPv4)
        return endsInANumber(host);
    }

    /** Whether {@code host} (canonical) is {@code localhost} or a name below it, with or without a trailing dot. */
    static boolean isLocalhost(String host) {
        int end = host.endsWith(".") ? host.length() - 1 : host.length();
        int start = end - "localhost".length();
        return start >= 0 && host.regionMatches(start, "localhost", 0, "localhost".length())
                && (start == 0 || host.charAt(start - 1) == '.');
    }

    // ------------------------------------------------------------------ domain to ASCII

    /** UTS 46 ToASCII with the URL Standard's switches; null on an error that the standard does not ignore. */
    private static String domainToAscii(String domain) {
        if (asciiWithoutAceLabel(domain)) {
            return lowerAscii(domain); // the standard's own shortcut: equal to UTS 46 for such input
        }
        StringBuilder out = new StringBuilder(domain.length() + 16);
        IDNA.Info info = new IDNA.Info();
        UTS46.nameToASCII(domain, out, info);
        for (IDNA.Error error : info.getErrors()) {
            if (!IGNORED.contains(error)) {
                return null;
            }
        }
        return out.toString();
    }

    /** ASCII, and no label starts with {@code xn--} (case-insensitive). */
    private static boolean asciiWithoutAceLabel(String domain) {
        for (int i = 0; i < domain.length(); i++) {
            if (domain.charAt(i) >= 0x80) {
                return false;
            }
            if ((i == 0 || domain.charAt(i - 1) == '.') && domain.regionMatches(true, i, "xn--", 0, 4)) {
                return false;
            }
        }
        return true;
    }

    /** {@code s} in ASCII lower case; the same instance if it has no upper-case letter (no allocation). */
    private static String lowerAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                char[] chars = s.toCharArray();
                for (int j = i; j < chars.length; j++) {
                    if (chars[j] >= 'A' && chars[j] <= 'Z') {
                        chars[j] = (char) (chars[j] + ('a' - 'A'));
                    }
                }
                return new String(chars);
            }
        }
        return s;
    }

    /** Percent-decoding, then UTF-8 decoding with replacement (U+FFFD, which UTS 46 refuses). */
    private static String percentDecode(String s) {
        byte[] bytes = s.getBytes(UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream(bytes.length);
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] == '%' && i + 2 < bytes.length && hex(bytes[i + 1]) >= 0 && hex(bytes[i + 2]) >= 0) {
                out.write(hex(bytes[i + 1]) * 16 + hex(bytes[i + 2]));
                i += 2;
            } else {
                out.write(bytes[i]);
            }
        }
        return out.toString(UTF_8);
    }

    private static int hex(int c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    /** The URL Standard's forbidden domain code points (forbidden host code points, C0 controls, %, DEL). */
    private static boolean forbiddenDomainCodePoint(char c) {
        if (c <= 0x20 || c == 0x7f) {
            return true;
        }
        return switch (c) {
            case '#', '%', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|' -> true;
            default -> false;
        };
    }

    // ------------------------------------------------------------------ IPv4

    /** The URL Standard's "ends in a number checker". */
    private static boolean endsInANumber(String s) {
        int end = s.length();
        if (end > 0 && s.charAt(end - 1) == '.') {
            if (end == 1) {
                return false;
            }
            end--;
        }
        int start = s.lastIndexOf('.', end - 1) + 1;
        if (start == end) {
            return false;
        }
        boolean digits = true;
        for (int i = start; i < end; i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') {
                digits = false;
                break;
            }
        }
        return digits || ipv4Number(s, start, end) >= 0;
    }

    /** The URL Standard's IPv4 parser: the address as an unsigned 32-bit value, or -1 on failure. */
    static long ipv4(String s) {
        int end = s.length();
        if (end > 1 && s.charAt(end - 1) == '.') {
            end--; // one empty last part is allowed
        }
        long[] numbers = new long[4];
        int count = 0;
        int start = 0;
        while (true) {
            int dot = s.indexOf('.', start);
            int partEnd = dot < 0 || dot > end ? end : dot;
            if (count == 4) {
                return -1;
            }
            long number = ipv4Number(s, start, partEnd);
            if (number < 0) {
                return -1;
            }
            numbers[count++] = number;
            if (partEnd == end) {
                break;
            }
            start = partEnd + 1;
        }
        for (int i = 0; i < count - 1; i++) {
            if (numbers[i] > 255) {
                return -1;
            }
        }
        if (numbers[count - 1] >= 1L << (8 * (5 - count))) {
            return -1;
        }
        long ipv4 = numbers[count - 1];
        for (int i = 0; i < count - 1; i++) {
            ipv4 += numbers[i] << (8 * (3 - i));
        }
        return ipv4;
    }

    /** The URL Standard's IPv4 number parser (decimal, {@code 0x} hex, {@code 0} octal), or -1 on failure. */
    private static long ipv4Number(String s, int start, int end) {
        if (start == end) {
            return -1;
        }
        int radix = 10;
        if (end - start >= 2 && s.charAt(start) == '0' && (s.charAt(start + 1) == 'x' || s.charAt(start + 1) == 'X')) {
            radix = 16;
            start += 2;
        } else if (end - start >= 2 && s.charAt(start) == '0') {
            radix = 8;
            start++;
        }
        long value = 0;
        for (int i = start; i < end; i++) {
            int digit = Character.digit(s.charAt(i), radix);
            if (digit < 0 || s.charAt(i) >= 0x80) {
                return -1;
            }
            value = value * radix + digit;
            if (value > 0xFFFF_FFFFL) {
                value = 0x1_0000_0000L; // too large for any part; keeps parsing the digits
            }
        }
        return value;
    }

    private static String serializeIpv4(long address) {
        return ((address >> 24) & 0xff) + "." + ((address >> 16) & 0xff) + "." + ((address >> 8) & 0xff) + "."
                + (address & 0xff);
    }

    // ------------------------------------------------------------------ IPv6

    /** The URL Standard's IPv6 parser on {@code s[from, to)}: eight 16-bit pieces, or null on failure. */
    static int[] ipv6(String s, int from, int to) {
        int[] address = new int[8];
        int pieceIndex = 0;
        int compress = -1;
        int p = from;
        if (p < to && s.charAt(p) == ':') {
            if (p + 1 >= to || s.charAt(p + 1) != ':') {
                return null;
            }
            p += 2;
            pieceIndex++;
            compress = pieceIndex;
        }
        while (p < to) {
            if (pieceIndex == 8) {
                return null;
            }
            if (s.charAt(p) == ':') {
                if (compress != -1) {
                    return null;
                }
                p++;
                pieceIndex++;
                compress = pieceIndex;
                continue;
            }
            int value = 0;
            int length = 0;
            while (length < 4 && p < to && hex(s.charAt(p)) >= 0) {
                value = value * 16 + hex(s.charAt(p));
                p++;
                length++;
            }
            if (p < to && s.charAt(p) == '.') {
                if (length == 0) {
                    return null;
                }
                p -= length;
                if (pieceIndex > 6) {
                    return null;
                }
                int numbersSeen = 0;
                while (p < to) {
                    int ipv4Piece = -1;
                    if (numbersSeen > 0) {
                        if (s.charAt(p) == '.' && numbersSeen < 4) {
                            p++;
                        } else {
                            return null;
                        }
                    }
                    if (p >= to || s.charAt(p) < '0' || s.charAt(p) > '9') {
                        return null;
                    }
                    while (p < to && s.charAt(p) >= '0' && s.charAt(p) <= '9') {
                        int number = s.charAt(p) - '0';
                        if (ipv4Piece == -1) {
                            ipv4Piece = number;
                        } else if (ipv4Piece == 0) {
                            return null;
                        } else {
                            ipv4Piece = ipv4Piece * 10 + number;
                        }
                        if (ipv4Piece > 255) {
                            return null;
                        }
                        p++;
                    }
                    address[pieceIndex] = address[pieceIndex] * 0x100 + ipv4Piece;
                    numbersSeen++;
                    if (numbersSeen == 2 || numbersSeen == 4) {
                        pieceIndex++;
                    }
                }
                if (numbersSeen != 4) {
                    return null;
                }
                break;
            } else if (p < to && s.charAt(p) == ':') {
                p++;
                if (p >= to) {
                    return null;
                }
            } else if (p < to) {
                return null;
            }
            address[pieceIndex] = value;
            pieceIndex++;
        }
        if (compress != -1) {
            int swaps = pieceIndex - compress;
            pieceIndex = 7;
            while (pieceIndex != 0 && swaps > 0) {
                int t = address[pieceIndex];
                address[pieceIndex] = address[compress + swaps - 1];
                address[compress + swaps - 1] = t;
                pieceIndex--;
                swaps--;
            }
        } else if (pieceIndex != 8) {
            return null;
        }
        return address;
    }

    /** The URL Standard's IPv6 serializer, in brackets: the first longest run of two or more zero pieces as {@code ::}. */
    private static String serializeIpv6(int[] address) {
        int compress = -1;
        int longest = 1;
        for (int i = 0; i < 8; ) {
            if (address[i] != 0) {
                i++;
                continue;
            }
            int j = i;
            while (j < 8 && address[j] == 0) {
                j++;
            }
            if (j - i > longest) {
                longest = j - i;
                compress = i;
            }
            i = j;
        }
        StringBuilder out = new StringBuilder(41).append('[');
        boolean ignore0 = false;
        for (int i = 0; i < 8; i++) {
            if (ignore0 && address[i] == 0) {
                continue;
            }
            ignore0 = false;
            if (compress == i) {
                out.append(i == 0 ? "::" : ":");
                ignore0 = true;
                continue;
            }
            out.append(Integer.toHexString(address[i]));
            if (i != 7) {
                out.append(':');
            }
        }
        return out.append(']').toString();
    }
}
