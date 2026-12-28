package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Arr;
import app.hatchlock.vault.JsonValue.Member;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Small helpers over the format 7 JSON values ({@link JsonValue}) for the reference merge. */
final class Json {

    static final long MAX_INTEGER = 9_007_199_254_740_991L; // 2^53 − 1
    private static final Pattern INTEGER = Pattern.compile("0|[1-9][0-9]{0,15}");
    private static final Pattern INSTANT = Pattern.compile(
            "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z");

    private Json() {
    }

    /** Parses a JSON object by the reader rules of format 7 (8.1). */
    static Obj parse(String text) {
        return JsonValue.parse(text.getBytes(UTF_8), 64);
    }

    static String text(JsonValue value) {
        return new String(value.canonical(), UTF_8);
    }

    static Obj obj(JsonValue value) {
        return value instanceof Obj o ? o : null;
    }

    static String str(JsonValue value) {
        return value instanceof Str(String s) ? s : null;
    }

    /** An integer of 8.2 ({@code 0} or {@code [1-9][0-9]*}) within 0 to 2^53 − 1, else −1. */
    static long integer(JsonValue value) {
        if (value instanceof Num(String literal) && INTEGER.matcher(literal).matches()) {
            long n = Long.parseLong(literal);
            return n <= MAX_INTEGER ? n : -1;
        }
        return -1;
    }

    /**
     * An instant of format 7, 8.2: {@code YYYY-MM-DDTHH:MM:SS[.F]Z}, year 0001 to 9999, a valid date of
     * the proleptic Gregorian calendar, hour 00 to 23, minute and second 00 to 59 (no leap second).
     */
    static boolean isInstant(String text) {
        if (text == null || !INSTANT.matcher(text).matches()) {
            return false;
        }
        int year = Integer.parseInt(text.substring(0, 4));
        int month = Integer.parseInt(text.substring(5, 7));
        int day = Integer.parseInt(text.substring(8, 10));
        int hour = Integer.parseInt(text.substring(11, 13));
        int minute = Integer.parseInt(text.substring(14, 16));
        int second = Integer.parseInt(text.substring(17, 19));
        if (year < 1 || month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59) {
            return false;
        }
        return day <= java.time.YearMonth.of(year, month).lengthOfMonth();
    }

    /** Compares two instants of 8.2 as points in time. */
    static int compareInstants(String a, String b) {
        return Instant.parse(a).compareTo(Instant.parse(b));
    }

    /** Compares byte strings as unsigned bytes, a proper prefix first. */
    static int compareBytes(byte[] a, byte[] b) {
        return java.util.Arrays.compareUnsigned(a, b);
    }

    static int compareUtf8(String a, String b) {
        return compareBytes(a.getBytes(UTF_8), b.getBytes(UTF_8));
    }

    /** The object with {@code key} set to {@code value}: in place if present, else appended. */
    static Obj with(Obj obj, String key, JsonValue value) {
        List<Member> members = new ArrayList<>(obj.members());
        for (int i = 0; i < members.size(); i++) {
            if (members.get(i).key().equals(key)) {
                members.set(i, new Member(key, value));
                return new Obj(members);
            }
        }
        members.add(new Member(key, value));
        return new Obj(members);
    }

    static Obj without(Obj obj, String key) {
        List<Member> members = new ArrayList<>();
        for (Member member : obj.members()) {
            if (!member.key().equals(key)) {
                members.add(member);
            }
        }
        return new Obj(members);
    }

    static List<JsonValue> items(JsonValue value) {
        return value instanceof Arr(List<JsonValue> items) ? items : List.of();
    }

    static Obj object(Object... keysAndValues) {
        List<Member> members = new ArrayList<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            members.add(new Member((String) keysAndValues[i], (JsonValue) keysAndValues[i + 1]));
        }
        return new Obj(members);
    }
}
