package app.hatchlock.cli;

import app.hatchlock.crypto.Utf8;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

/**
 * The clipboard through the platform's command line tools: {@code pbcopy}/{@code pbpaste} on
 * macOS, {@code clip.exe} and PowerShell on Windows, {@code wl-copy}/{@code wl-paste} (Wayland),
 * {@code xclip} or {@code xsel} (X11) on Linux.
 * <p>
 * The text always goes through the tool's standard input, never on its command line, where
 * every user of the machine could read it in the process list. Each tool is started by its absolute path in the
 * system's own folders ({@code /usr/bin/pbcopy}, {@code %SystemRoot%\System32\clip.exe}; on Linux the first of
 * {@code /usr/bin}, {@code /bin}, {@code /usr/local/bin}), never looked up in the inherited {@code PATH}, so a
 * program of the same name earlier on the path never gets a password. A tool that does not finish within 10 s is
 * killed ({@code destroyForcibly}).
 * <p>
 * Limits: clipboard managers and the clipboard history of the desktop (e.g. Windows Win+V)
 * may keep their own copy, which this program cannot clear. On X11 and Wayland the copy
 * lives in a small background process of xclip, xsel or wl-copy until the clipboard changes.
 */
final class SystemClipboard implements Clipboard {

    private static final int MAX_READ_BYTES = 1 << 20;
    private static final long TIMEOUT_SECONDS = 10;
    /** Where a Linux clipboard tool may be, in this order; never the inherited {@code PATH}. */
    static final List<String> SYSTEM_DIRECTORIES = List.of("/usr/bin", "/bin", "/usr/local/bin");

    /**
     * The commands of one clipboard tool.
     *
     * @param write  reads the new content from standard input
     * @param read   prints the content to standard output
     * @param clear  empties the clipboard; null: write nothing
     * @param utf16  input as UTF-16LE with byte order mark (clip.exe), else UTF-8
     */
    record Tool(List<String> write, List<String> read, List<String> clear, boolean utf16) {
    }

    private final Tool tool;

    SystemClipboard(Tool tool) {
        this.tool = tool;
    }

    /**
     * The clipboard of this computer.
     *
     * @throws IllegalStateException if no clipboard tool is installed (message says which to install)
     */
    static SystemClipboard detect() {
        return new SystemClipboard(toolFor(System.getProperty("os.name"), System.getenv(),
                SystemClipboard::inSystemDirectories));
    }

    /**
     * Chooses the tool for an operating system and its environment; {@code locate} gives the absolute path of a Linux
     * tool in {@link #SYSTEM_DIRECTORIES}, or null if it is not installed there.
     */
    static Tool toolFor(String osName, Map<String, String> environment, Function<String, String> locate) {
        String os = osName.toLowerCase(Locale.ROOT);
        if (os.contains("mac")) {
            return new Tool(List.of("/usr/bin/pbcopy"), List.of("/usr/bin/pbpaste"), null, false);
        }
        if (os.contains("win")) {
            String root = environment.getOrDefault("SystemRoot", "C:\\Windows");
            String system = root + "\\System32\\";
            return new Tool(List.of(system + "clip.exe"),
                    List.of(system + "WindowsPowerShell\\v1.0\\powershell.exe", "-NoProfile", "-NonInteractive",
                            "-Command", "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-Clipboard -Raw"),
                    null, true);
        }
        String wlCopy = locate.apply("wl-copy");
        String wlPaste = locate.apply("wl-paste");
        if (environment.get("WAYLAND_DISPLAY") != null && wlCopy != null && wlPaste != null) {
            return new Tool(List.of(wlCopy), List.of(wlPaste, "--no-newline"), List.of(wlCopy, "--clear"), false);
        }
        String xclip = locate.apply("xclip");
        if (xclip != null) {
            return new Tool(List.of(xclip, "-selection", "clipboard", "-in"),
                    List.of(xclip, "-selection", "clipboard", "-out"), null, false);
        }
        String xsel = locate.apply("xsel");
        if (xsel != null) {
            return new Tool(List.of(xsel, "--clipboard", "--input"), List.of(xsel, "--clipboard", "--output"),
                    List.of(xsel, "--clipboard", "--clear"), false);
        }
        throw new IllegalStateException("No clipboard tool found. Install wl-clipboard (Wayland), xclip or xsel, "
                + "or use --show instead of --copy.");
    }

    @Override
    public void write(char[] text) {
        byte[] input = tool.utf16() ? utf16WithByteOrderMark(text) : Utf8.encode(text);
        try {
            run(tool.write(), input);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    @Override
    public char[] read() {
        byte[] output = null;
        try {
            Process process = builder(tool.read()).redirectOutput(ProcessBuilder.Redirect.PIPE).start();
            try (InputStream in = process.getInputStream()) {
                output = in.readNBytes(MAX_READ_BYTES);
            }
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return null;
            }
            if (process.exitValue() != 0) {
                return null;
            }
            int length = output.length;
            if (tool.utf16()) { // PowerShell ends its output with a line break
                length -= length >= 2 && output[length - 2] == '\r' && output[length - 1] == '\n' ? 2 : 0;
            }
            return Utf8.decode(output, 0, length);
        } catch (IOException | IllegalArgumentException e) {
            return null; // not readable, or not text: certainly not our password
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } finally {
            if (output != null) {
                Arrays.fill(output, (byte) 0);
            }
        }
    }

    @Override
    public void clear() {
        if (tool.clear() != null) {
            run(tool.clear(), new byte[0]);
        } else {
            write(new char[0]);
        }
    }

    /** Runs a tool with the input on its standard input. */
    private static void run(List<String> command, byte[] input) {
        try {
            // xclip, xsel and wl-copy stay in the background with inherited output: never wait for it
            Process process = builder(command).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            try (OutputStream out = process.getOutputStream()) {
                out.write(input);
            }
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly(); // a hung tool must not keep the text in its pipe
                throw new IllegalStateException("The clipboard could not be written (" + command.getFirst()
                        + " did not finish).");
            }
            if (process.exitValue() != 0) {
                throw new IllegalStateException("The clipboard could not be written (" + command.getFirst() + ").");
            }
        } catch (IOException e) {
            throw new IllegalStateException("The clipboard could not be written: " + command.getFirst()
                    + " cannot be started.", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while writing the clipboard.", e);
        }
    }

    private static ProcessBuilder builder(List<String> command) {
        ProcessBuilder builder = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD);
        // pbcopy and pbpaste convert with the locale's encoding; make it UTF-8
        builder.environment().put("LC_CTYPE", "UTF-8");
        return builder;
    }

    /** clip.exe reads UTF-16 only with a byte order mark, otherwise the console code page. */
    static byte[] utf16WithByteOrderMark(char[] text) {
        byte[] bytes = new byte[2 + 2 * text.length];
        bytes[0] = (byte) 0xFF;
        bytes[1] = (byte) 0xFE;
        for (int i = 0; i < text.length; i++) {
            bytes[2 + 2 * i] = (byte) text[i];
            bytes[3 + 2 * i] = (byte) (text[i] >>> 8);
        }
        return bytes;
    }

    /** The absolute path of a program in the first of {@link #SYSTEM_DIRECTORIES} that has it, or null. */
    private static String inSystemDirectories(String program) {
        for (String directory : SYSTEM_DIRECTORIES) {
            Path candidate = Path.of(directory, program);
            if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                return candidate.toString();
            }
        }
        return null;
    }
}
