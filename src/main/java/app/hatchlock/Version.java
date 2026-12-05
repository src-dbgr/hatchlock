package app.hatchlock;

import java.io.IOException;
import java.io.InputStream;
import java.util.Optional;
import java.util.Properties;
import java.util.regex.Pattern;

/**
 * The application version, as the build wrote it into {@code version.properties} (Maven
 * resource filtering of {@code ${project.version}}). Read locally only: the app never asks
 * the network for a newer version.
 */
public final class Version {

    /** What a release-please version looks like (e.g. 1.1.0, 1.2.0-SNAPSHOT); anything else counts as unknown. */
    private static final Pattern VALID = Pattern.compile("\\d+\\.\\d+\\.\\d+[0-9A-Za-z.+-]{0,40}");

    private static final Optional<String> CURRENT = read();

    private Version() {
    }

    /**
     * The version of this build, or empty for a build without resource filtering (e.g. classes
     * compiled by an IDE) or a damaged resource.
     */
    public static Optional<String> current() {
        return CURRENT;
    }

    private static Optional<String> read() {
        try (InputStream in = Version.class.getResourceAsStream("version.properties")) {
            return in == null ? Optional.empty() : parse(in);
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    /** The version in a {@code version.properties} stream; empty if unfiltered or malformed. */
    static Optional<String> parse(InputStream in) throws IOException {
        Properties properties = new Properties();
        properties.load(in);
        String version = properties.getProperty("version", "").strip();
        return VALID.matcher(version).matches() ? Optional.of(version) : Optional.empty();
    }
}
