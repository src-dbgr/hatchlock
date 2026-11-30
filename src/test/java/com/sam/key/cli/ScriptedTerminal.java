package com.sam.key.cli;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * Terminal that replays prepared input and records all output.
 */
final class ScriptedTerminal implements Terminal {

    private final Deque<String> input;
    final List<String> output = new ArrayList<>();
    final List<String> errors = new ArrayList<>();
    final List<String> secrets = new ArrayList<>();

    ScriptedTerminal(String... input) {
        this.input = new ArrayDeque<>(List.of(input));
    }

    @Override
    public String readLine(String prompt) {
        if (input.isEmpty()) {
            throw new EndOfInputException();
        }
        return input.removeFirst();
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
