package app.hatchlock.importer;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * The recognised column names of a header row, lower-cased and trimmed.
 * <p>
 * Header cells are compared with the known names directly on the {@code char[]}; only a
 * cell that matches becomes a {@link String}. A file without a header row thus never
 * turns its first data row (which may hold a password) into a String.
 */
final class HeaderColumns {

    /** Every column name any format or synonym list refers to. */
    static final Set<String> KNOWN = Set.of(
            // Bitwarden
            "folder", "favorite", "type", "name", "notes", "fields", "reprompt",
            "login_uri", "login_username", "login_password", "login_totp",
            // 1Password
            "title", "url", "website", "username", "password", "otpauth", "archived", "tags",
            // Chrome / Edge / Brave
            "note",
            // Proton Pass (Apple Passwords and Safari use names listed above)
            "autofillurls", "totp", "createtime", "modifytime", "vault",
            // Firefox
            "httprealm", "formactionorigin", "guid", "timecreated", "timelastused", "timepasswordchanged",
            // generic synonyms
            "site", "account", "service", "uri", "web site", "user", "user name", "login", "login name",
            "email", "e-mail", "pass", "passwd", "pwd", "comment", "comments", "extra");

    private final List<String> names; // null where the cell is not a known name

    private HeaderColumns(List<String> names) {
        this.names = names;
    }

    static HeaderColumns of(CsvRow header) {
        List<String> names = new ArrayList<>(header.size());
        for (int i = 0; i < header.size(); i++) {
            names.add(recognise(header.field(i)));
        }
        return new HeaderColumns(Collections.unmodifiableList(names));
    }

    /** Index of the first candidate present in the header, or -1. */
    int indexOf(String... candidates) {
        for (String candidate : candidates) {
            int index = names.indexOf(candidate);
            if (index >= 0) {
                return index;
            }
        }
        return -1;
    }

    boolean containsAll(String... required) {
        for (String name : required) {
            if (!names.contains(name)) {
                return false;
            }
        }
        return true;
    }

    int size() {
        return names.size();
    }

    /** The known name of column {@code index}, null if the header cell is not a known name. */
    String name(int index) {
        return names.get(index);
    }

    /**
     * Column {@code index} of {@code header} as the import summary names it: the header cell as written (control
     * characters removed, at most 40 characters), or its position if the cell is empty. Only for the header of a
     * file whose format was recognised (so that the row is a header, not data).
     */
    static String shown(CsvRow header, int index) {
        String text = BitwardenJson.shown(new String(header.field(index)).strip().replace("﻿", ""), 40).strip();
        return text.isEmpty() ? "column " + (index + 1) + " (no header)" : text;
    }

    private static String recognise(char[] cell) {
        int start = 0;
        int end = cell.length;
        while (start < end && isPadding(cell[start])) {
            start++;
        }
        while (end > start && isPadding(cell[end - 1])) {
            end--;
        }
        for (String name : KNOWN) {
            if (matches(cell, start, end, name)) {
                return name;
            }
        }
        return null;
    }

    private static boolean matches(char[] cell, int start, int end, String name) {
        if (end - start != name.length()) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            if (Character.toLowerCase(cell[start + i]) != name.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isPadding(char c) {
        return Character.isWhitespace(c) || c == '﻿' || c == ' ';
    }
}
