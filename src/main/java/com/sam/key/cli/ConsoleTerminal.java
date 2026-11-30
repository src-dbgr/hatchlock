package com.sam.key.cli;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.UncheckedIOException;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Terminal backed by {@link System#console()}. Falls back to plain stdin/stdout
 * (with a warning, since input is then echoed) when no console is attached,
 * e.g. when started from an IDE.
 */
public final class ConsoleTerminal implements Terminal {

    private static final String RESET = "\u001B[0m";
    private static final String RED = "\u001B[31m";
    private static final String GREEN = "\u001B[32m";
    private static final String YELLOW = "\u001B[33m";
    private static final String MAGENTA = "\u001B[35m";
    private static final String HIDDEN = "\u001B[30;40m";

    private final Console console;
    private final BufferedReader in;
    private final PrintStream out;
    private final boolean colors;
    private boolean echoWarningShown = false;

    ConsoleTerminal(Console console, InputStream in, PrintStream out, boolean colors) {
        this.console = console;
        this.in = new BufferedReader(new InputStreamReader(in, UTF_8));
        this.out = out;
        this.colors = colors;
    }

    /** Colours are disabled without a console or if NO_COLOR is set (https://no-color.org). */
    public static ConsoleTerminal create() {
        Console console = System.console();
        boolean colors = console != null && System.getenv("NO_COLOR") == null;
        return new ConsoleTerminal(console, System.in, System.out, colors);
    }

    @Override
    public String readLine(String prompt) {
        return readRawLine(prompt).strip();
    }

    private String readRawLine(String prompt) {
        out.print(colored(GREEN, prompt) + " ");
        out.flush();
        try {
            String line = in.readLine();
            if (line == null) {
                throw new EndOfInputException();
            }
            return line;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public char[] readSecret(String prompt) {
        if (console != null) {
            char[] secret = console.readPassword("%s ", colored(GREEN, prompt));
            if (secret == null) {
                throw new EndOfInputException();
            }
            return secret;
        }
        if (!echoWarningShown) {
            warning("No console available - secret input will be visible!");
            echoWarningShown = true;
        }
        // Never strip secrets: Console.readPassword keeps surrounding spaces, so must the fallback
        return readRawLine(prompt).toCharArray();
    }

    @Override
    public void info(String message) {
        out.println(message);
    }

    @Override
    public void warning(String message) {
        out.println(colored(YELLOW, message));
    }

    @Override
    public void error(String message) {
        out.println(colored(RED, message));
    }

    @Override
    public void secret(String label, String value, boolean masked) {
        if (masked && !colors) {
            warning("This terminal cannot mask output - the password is shown in plain text.");
        }
        String shown = masked && colors ? HIDDEN + value + RESET : colored(MAGENTA, value);
        out.println(label + " " + shown);
    }

    private String colored(String color, String text) {
        return colors ? color + text + RESET : text;
    }
}
