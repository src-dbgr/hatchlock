package app.hatchlock.cli;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class CommandsTest {

    private static Commands.Command check(String commandLine) {
        return Commands.check(Arguments.parse(commandLine.isEmpty() ? new String[0] : commandLine.split(" ")));
    }

    private static String error(String commandLine) {
        return assertThrows(IllegalArgumentException.class, () -> check(commandLine)).getMessage();
    }

    @Test
    void everyCommandTakesItsOwnOptionsOnly() {
        assertEquals("get", check("get github --show --previous 1 --vault work --keyfile k").name());
        assertEquals("add", check("add x --user a --url u --notes n --length 20 --classes lud --yes").name());
        assertEquals("", check("--no-browser --vault work --keyfile k").name());
        assertEquals("vaults", check("vaults delete old --yes --vault /x/old.db").name());

        String message = error("list --show");
        assertTrue(message.startsWith("--show does not apply to hatch list."), message);
        assertTrue(message.contains("hatch list [<word> ...]"), "with the command's usage: " + message);
        assertTrue(error("rm github --show --length 20").startsWith("--length, --show do not apply to hatch rm."));
        assertTrue(error("token --vault work").startsWith("--vault does not apply to hatch token."));
        assertTrue(error("vaults --keyfile k").startsWith("--keyfile does not apply to hatch vaults."));
        assertTrue(error("--copy").startsWith("--copy does not apply to hatch (the browser app)."));
        assertTrue(error("import-csv f --stored").startsWith("--stored does not apply to hatch import-csv."));
        assertEquals("Unknown command \"nonsense\".", error("nonsense"));
    }

    @Test
    void missingArgumentsAreReportedBeforeTheVaultIsOpened() {
        for (String command : List.of("get", "rotate", "rm", "set-password")) {
            String message = error(command);
            assertTrue(message.startsWith("hatch " + command + " needs a search term, e.g. github."), message);
        }
        assertTrue(error("import").startsWith("hatch import needs a file to import, or a site and a token."));
        assertTrue(error("import-csv").startsWith("hatch import-csv needs the CSV file."));
        assertTrue(error("export-csv --yes").startsWith("hatch export-csv needs the file to write."));
        assertDoesNotThrow(() -> check("get github"));
        assertDoesNotThrow(() -> check("add"), "add asks for the site");
        assertDoesNotThrow(() -> check("list"));
    }

    @Test
    void helpIsAlwaysAllowed() {
        for (String command : List.of("get --help", "token --help", "vaults --help", "--help")) {
            assertDoesNotThrow(() -> check(command), command);
        }
    }

    @Test
    void everyCommandHasAUsageThatNamesItsOptions() {
        for (String name : List.of("", "init", "list", "get", "add", "set-password", "rotate", "rm", "import", "import-csv", "export",
                "export-csv", "master", "keyfile", "vaults", "passphrase", "token", "help")) {
            Commands.Command command = Commands.find(name).orElseThrow(() -> new AssertionError(name));
            for (String option : command.options()) {
                assertTrue(command.usage().contains(option), name + " documents " + option);
            }
        }
        assertTrue(Commands.find("--cli").isEmpty());
    }

    /** {@code hatch rekey --no-keyfile} was in the help, and refused as unknown. */
    @Test
    void everyOptionOfACommandCanBeTyped() {
        for (Commands.Command command : Commands.all()) {
            for (String option : command.options()) {
                assertTrue(Arguments.FLAGS.contains(option) || Arguments.VALUE_OPTIONS.contains(option), command.name() + " " + option);
                assertTrue(command.usage().contains(option) || Set.of("--vault", "--keyfile").contains(option), command.name() + " documents " + option);
            }
        }
    }

    @Test
    void theOptionsOfACommandLine() {
        assertEquals(Set.of("--show", "--vault"), Arguments.parse(new String[]{"get", "x", "--show", "--vault", "w"}).options());
    }
}
