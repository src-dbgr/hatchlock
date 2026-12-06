package app.hatchlock.cli;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * Terminal that replays prepared input and records all output.
 */
class ScriptedTerminal implements Terminal {

    private final Deque<String> input;
    final List<String> output = new ArrayList<>();
    final List<String> errors = new ArrayList<>();
    final List<String> secrets = new ArrayList<>();

    ScriptedTerminal(String... input) {
        this.input = new ArrayDeque<>(List.of(input));
    }

    /**
     * Input that answers a prompt "Group N:" with group N of the recovery code shown last, as a user
     * types it from the sheet; {@link #WRONG_GROUP} types a group that does not match.
     */
    static final String GROUP = "{group}";
    static final String WRONG_GROUP = "{wrong group}";
    final List<String> prompts = new ArrayList<>();

    @Override
    public String readLine(String prompt) {
        prompts.add(prompt);
        if (input.isEmpty()) {
            throw new EndOfInputException();
        }
        String next = input.removeFirst();
        if (next.equals(GROUP) || next.equals(WRONG_GROUP)) {
            java.util.regex.Matcher group = java.util.regex.Pattern.compile("Group (\\d+):").matcher(prompt);
            if (!group.matches()) {
                throw new AssertionError("Not a prompt for a group: " + prompt);
            }
            String typed = recoveryCodeGroups()[Integer.parseInt(group.group(1)) - 1];
            return next.equals(GROUP) ? typed : (typed.startsWith("0") ? "1" : "0") + typed.substring(1);
        }
        return next;
    }

    /** The 11 groups of the recovery code shown last. */
    String[] recoveryCodeGroups() {
        return recoveryCode().substring("spmr1:".length()).split("-");
    }

    /** The recovery code shown last ({@code spmr1:…}). */
    String recoveryCode() {
        return secrets.reversed().stream().filter(s -> s.startsWith("spmr1:")).findFirst()
                .orElseThrow(() -> new AssertionError("No recovery code was shown"));
    }

    @Override
    public char[] readSecret(String prompt) {
        return readLine(prompt).toCharArray();
    }

    @Override
    public void info(String message) {
        output.add(message);
    }

    @Override
    public void warning(String message) {
        output.add(message);
    }

    @Override
    public void error(String message) {
        errors.add(message);
    }

    @Override
    public void secret(String label, char[] value, boolean masked) {
        secrets.add(new String(value));
    }

    String tokenFromOutput() {
        return output.stream()
                .filter(line -> line.startsWith("Token:"))
                .map(line -> line.substring("Token:".length()).strip())
                .findFirst()
                .orElseThrow();
    }
}
