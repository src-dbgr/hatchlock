package app.hatchlock.bridge.host;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The values the server sends to pick one of several texts of a browser-connection code are the ones the web app
 * has texts for (VARIANTS in web/src/api/serverMessages.ts) and docs/API.md lists: a renamed or new value would
 * otherwise fall back to the English text without notice.
 */
class ProblemNamesTest {

    private static final Pattern QUOTED = Pattern.compile("\"([A-Za-z]+)\"");
    private static final Pattern BACKTICKED = Pattern.compile("`([a-z][A-Za-z]*)`");

    /** The values of {@code field} that VARIANTS lists for {@code code}. */
    private static List<String> web(String code, String field) throws Exception {
        String source = Files.readString(Path.of("web/src/api/serverMessages.ts"));
        Matcher m = Pattern.compile("\\b" + code + ": \\{\\s*" + field + ": \\[([^\\]]*)\\]").matcher(source);
        assertTrue(m.find(), "VARIANTS has " + code);
        return QUOTED.matcher(m.group(1)).results().map(r -> r.group(1)).toList();
    }

    /** The values docs/API.md lists after {@code field:} in the row of {@code code}, without the data in parentheses. */
    private static List<String> documented(String code, String field) throws Exception {
        String api = Files.readString(Path.of("docs/API.md"));
        Matcher row = Pattern.compile("^\\| `" + code + "` \\|([^|]*)\\|", Pattern.MULTILINE).matcher(api);
        assertTrue(row.find(), "docs/API.md documents " + code);
        String data = row.group(1);
        String values = data.substring(data.indexOf("`" + field + "`:") + field.length() + 3)
                .replaceAll("\\([^)]*\\)", "").split(", `")[0]; // up to the next field
        return BACKTICKED.matcher(values).results().map(r -> r.group(1)).toList();
    }

    @Test
    void theProblemsOfTheInstallationCheckHaveTextsAndAreDocumented() throws Exception {
        assertEquals(InstallationCheck.PROBLEMS, web("INSTALLATION_PATH", "problem"));
        assertEquals(InstallationCheck.PROBLEMS, documented("INSTALLATION_PATH", "problem"));
    }

    @Test
    void theProblemsOfTheCheckAtStartHaveTextsAndAreDocumented() throws Exception {
        assertEquals(BrowserHosts.REMOVAL_PROBLEMS, web("HOST_REMOVED_AT_START", "problem"));
        assertEquals(BrowserHosts.REMOVAL_PROBLEMS, documented("HOST_REMOVED_AT_START", "problem"));
    }

    @Test
    void everySystemHasItsAdvice() throws Exception {
        List<String> systems = Arrays.stream(Installation.Os.values())
                .map(os -> os.name().toLowerCase(Locale.ROOT)).sorted().toList();
        assertEquals(systems, web("HOSTS_INSTALLATION_REFUSED", "os").stream().sorted().toList());
        assertEquals(systems, documented("HOSTS_INSTALLATION_REFUSED", "os").stream().sorted().toList());
    }

    @Test
    void anUnknownProblemIsRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> new InstallationCheck.Why("aNewCheck", "is new", java.util.Map.of()));
    }
}
