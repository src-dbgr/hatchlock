package app.hatchlock.bridge;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Every error of the bridge protocol has its row in docs/API.md ("Browser bridge", "Errors"), and no other. */
class BridgeErrorDocsTest {

    @Test
    void theErrorTableNamesExactlyTheCodes() throws Exception {
        String api = Files.readString(Path.of("docs/API.md"));
        int from = api.indexOf("### Errors", api.indexOf("## Browser bridge"));
        int to = api.indexOf("The relay answers these itself", from);
        Set<String> documented = new LinkedHashSet<>();
        Matcher row = Pattern.compile("(?m)^\\| `([A-Z_]+)` \\|").matcher(api.substring(from, to));
        while (row.find()) {
            documented.add(row.group(1));
        }
        Set<String> codes = new LinkedHashSet<>();
        Arrays.stream(BridgeError.values()).map(Enum::name).forEach(codes::add);
        assertEquals(new java.util.TreeSet<>(codes), new java.util.TreeSet<>(documented));
    }
}
