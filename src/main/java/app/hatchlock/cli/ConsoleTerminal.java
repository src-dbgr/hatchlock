package app.hatchlock.cli;

import app.hatchlock.crypto.Secret;

import java.io.Console;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Terminal backed by {@link System#console()}, which reads secrets without echo and
 * wipes its internal buffers. Without a console (e.g. started from an IDE or with
 * piped input) it falls back to stdin, with a warning since input is then echoed.
 * <p>
 * Secrets never pass through buffered JDK readers or writers, whose buffers cannot
 * be wiped: stdin is read byte by byte into arrays owned by this class, and
 * passwords are written byte by byte to the stdout file descriptor.
 * <p>
 * Everything printed passes {@link Printable}: text from the vault or a file can never send
 * escape sequences to the terminal; only this class's own colours do.
 */
public final class ConsoleTerminal implements Terminal {

    private static final String RESET = "\u001B[0m";
    private static final String RED = "\u001B[31m";
    private static final String GREEN = "\u001B[32m";
    private static final String YELLOW = "\u001B[33m";
    private static final String MAGENTA = "\u001B[35m";
    private static final String HIDDEN = "\u001B[30;40m";

    private final Console console;
    private final InputStream in;
    private final PrintStream out;
    private final OutputStream rawOut;
    private final boolean colors;
    /** standard error: hints beside the output ({@link #note}) */
    private final PrintStream err;
    private boolean echoWarningShown = false;

    /**
     * @param in     unbuffered input, read byte by byte
     * @param out    for prompts and messages
     * @param rawOut unbuffered output for passwords; must end up in the same place as {@code out}
     */
    ConsoleTerminal(Console console, InputStream in, PrintStream out, OutputStream rawOut, boolean colors) {
        this(console, in, out, rawOut, colors, System.err);
    }

    /** @param err standard error, for {@link #note} */
    ConsoleTerminal(Console console, InputStream in, PrintStream out, OutputStream rawOut, boolean colors, PrintStream err) {
        this.console = console;
        this.in = in;
        this.out = out;
        this.rawOut = rawOut;
        this.colors = colors;
        this.err = err;
    }

    /**
     * Prompts, messages, warnings and errors on standard error; only {@link #output} (and a secret's
     * value) on standard output, e.g. for {@code hatch init --print-recovery-code}.
     */
    @Override
    public Terminal withMessagesOnStandardError() {
        return new ConsoleTerminal(console, in, err, rawOut, colors, err);
    }

    @Override
    public void output(char[] value) {
        char[] printable = value.clone();
        Printable.replaceInPlace(printable);
        byte[] bytes = Secret.encodeUtf8(printable);
        try {
            rawOut.write(bytes);
            rawOut.write('\n');
            rawOut.flush();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            Arrays.fill(bytes, (byte) 0);
            Arrays.fill(printable, '\0');
        }
    }

    /**
     * Whether {@code hatch} runs interactively: standard input and output are a terminal (a script
     * started from a terminal inherits it and counts as interactive). Only an interactive unlock
     * updates an older vault format (concept 15.3); with output piped ({@code hatch list | less})
     * this is false as well, which leaves the format alone, the safe side.
     */
    public static boolean isInteractive() {
        Console console = System.console();
        return console != null && console.isTerminal();
    }

    /** Colours are disabled without a console or if NO_COLOR is set (https://no-color.org). */
    public static ConsoleTerminal create() {
        Console console = System.console();
        boolean colors = console != null && System.getenv("NO_COLOR") == null;
        return new ConsoleTerminal(console, new FileInputStream(FileDescriptor.in), System.out,
                new FileOutputStream(FileDescriptor.out), colors);
    }

    @Override
    public String readLine(String prompt) {
        if (console != null) {
            String line = console.readLine("%s ", colored(GREEN, prompt));
            if (line == null) {
                throw new EndOfInputException();
            }
            return line.strip();
        }
        char[] line = readRawLine(prompt);
        try {
            return new String(line).strip();
        } finally {
            Arrays.fill(line, '\0');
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
        return readRawLine(prompt);
    }

    /** Reads one line byte by byte and decodes it; every intermediate buffer is wiped. */
    private char[] readRawLine(String prompt) {
        out.print(colored(GREEN, prompt) + " ");
        out.flush();
        byte[] bytes = new byte[256];
        int length = 0;
        try {
            int b;
            while ((b = in.read()) != -1 && b != '\n') {
                if (length == bytes.length) {
                    byte[] larger = Arrays.copyOf(bytes, bytes.length * 2);
                    Arrays.fill(bytes, (byte) 0);
                    bytes = larger;
                }
                bytes[length++] = (byte) b;
            }
            if (b == -1 && length == 0) {
                throw new EndOfInputException();
            }
            if (length > 0 && bytes[length - 1] == '\r') {
                length--;
            }
            return decodeUtf8(bytes, length);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static char[] decodeUtf8(byte[] bytes, int length) {
        CharsetDecoder decoder = UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        char[] buffer = new char[length]; // UTF-8 never yields more chars than bytes
        try {
            CharBuffer chars = CharBuffer.wrap(buffer);
            decoder.decode(ByteBuffer.wrap(bytes, 0, length), chars, true);
            decoder.flush(chars);
            return Arrays.copyOf(buffer, chars.position());
        } finally {
            Arrays.fill(buffer, '\0');
        }
    }

    @Override
    public void info(String message) {
        out.println(Printable.keepingLineBreaks(message));
    }

    @Override
    public void warning(String message) {
        out.println(colored(YELLOW, message));
    }

    @Override
    public void note(String message) {
        err.println(Printable.keepingLineBreaks(message));
    }

    @Override
    public void error(String message) {
        out.println(colored(RED, message));
    }

    @Override
    public void secret(String label, char[] value, boolean masked) {
        if (masked && !colors) {
            warning("This terminal cannot mask output - the password is shown in plain text.");
        }
        String style = !colors ? "" : masked ? HIDDEN : MAGENTA;
        out.print((label.isEmpty() ? "" : Printable.of(label) + " ") + style); // no label: the value alone on its line
        out.flush();
        char[] printable = value.clone(); // a saved password may contain anything
        int replaced = Printable.replaceInPlace(printable);
        byte[] bytes = Secret.encodeUtf8(printable);
        try {
            rawOut.write(bytes);
            rawOut.flush();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            Arrays.fill(bytes, (byte) 0);
            Arrays.fill(printable, '\0');
        }
        out.println(colors ? RESET : "");
        if (replaced > 0) {
            // a replaced character looks like a literal "?": say so, or the user types a wrong password
            warning(replacedNote(replaced));
        }
    }

    static String replacedNote(int replaced) {
        return "The password contains " + replaced + (replaced == 1 ? " invisible or control character" : " invisible or control characters")
                + ", shown as " + Printable.PLACEHOLDER + ". Use --copy to get it exactly.";
    }

    private String colored(String color, String text) {
        String printable = Printable.keepingLineBreaks(text);
        return colors ? color + printable + RESET : printable;
    }
}
