package app.hatchlock.cli;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Parsed command line: a command, positional arguments and options. Strict: unknown
 * options and missing option values are errors, never silently ignored. Which options a
 * command takes is checked by {@link Commands#check}.
 */
public final class Arguments {

    /** Options that take a value, e.g. {@code --user alice}. */
    static final Set<String> VALUE_OPTIONS = Set.of("--vault", "--keyfile", "--user", "--url", "--notes", "--length", "--classes",
            "--previous", "--duplicates", "--words", "--field", "--label", "--kind", "--role", "--value", "--format", "--tag", "--breached", "--sort",
            "--new-keyfile", "--file");
    /** Options without a value. */
    static final Set<String> FLAGS = Set.of("--trash-backups", "--show", "--copy", "--yes", "--no-browser", "--help", "--stored", "--dry-run",
            "--version", "--plain", "--print-recovery-code", "--favorites", "--expiring", "--dev", "--select", "--at-once",
            "--no-keyfile");

    private final String command;
    private final List<String> positional;
    private final Map<String, String> values;
    private final Set<String> flags;

    private Arguments(String command, List<String> positional, Map<String, String> values, Set<String> flags) {
        this.command = command;
        this.positional = positional;
        this.values = values;
        this.flags = flags;
    }

    /**
     * @throws IllegalArgumentException for unknown options or a missing option value
     */
    public static Arguments parse(String[] args) {
        List<String> positional = new ArrayList<>();
        Map<String, String> values = new HashMap<>();
        Set<String> flags = new HashSet<>();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (VALUE_OPTIONS.contains(arg)) {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException(arg + " needs a value");
                }
                values.put(arg, args[++i]);
            } else if (FLAGS.contains(arg)) {
                flags.add(arg);
            } else if (arg.startsWith("--")) {
                throw new IllegalArgumentException("Unknown option " + arg);
            } else {
                positional.add(arg);
            }
        }
        String command = positional.isEmpty() ? "" : positional.removeFirst();
        return new Arguments(command, List.copyOf(positional), Map.copyOf(values), Set.copyOf(flags));
    }

    /** The command, "" if none was given (the web app). */
    public String command() {
        return command;
    }

    public List<String> positional() {
        return positional;
    }

    /** All positional arguments joined with spaces, e.g. a search query of several words. */
    public String rest() {
        return String.join(" ", positional);
    }

    /** Every option that was given, with or without a value. */
    public Set<String> options() {
        Set<String> options = new HashSet<>(flags);
        options.addAll(values.keySet());
        return Set.copyOf(options);
    }

    public Optional<String> value(String option) {
        return Optional.ofNullable(values.get(option));
    }

    public boolean flag(String option) {
        return flags.contains(option);
    }

    public int intValue(String option, int defaultValue) {
        String value = values.get(option);
        if (value == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " needs a whole number, not \"" + value + "\"", e);
        }
    }
}
