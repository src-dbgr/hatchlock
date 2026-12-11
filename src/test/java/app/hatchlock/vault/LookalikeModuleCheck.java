package app.hatchlock.vault;

import java.util.List;

/**
 * Runs the lookalike check (UTS 46 and UTS 39 skeletons through ICU) in a JVM limited to the modules of the
 * runtime image (packaging/Package.java, MODULES), started by {@code ShadedJarIT} with the shipped jar: if ICU
 * needed a module the image lacks (java.desktop for its Bidi classes), a class would fail to load here.
 * Prints one line per host and exits with 1 on a wrong answer.
 */
public final class LookalikeModuleCheck {

    private LookalikeModuleCheck() {
    }

    public static void main(String[] args) {
        Lookalikes table = Lookalikes.of(List.of("github.com", "paypal.com", "google.com"));
        String[][] expected = {
                {"xn--gthub-n4a.com", "github.com", "true"},
                {"a-.xn--gthub-n4a.com", "github.com", "true"},
                {"google.paypa1.com", "paypal.com", "true"},
                {"github.com.evil.example", "github.com", "true"},
                {"githb.com", "github.com", "false"},
        };
        int wrong = 0;
        for (String[] row : expected) {
            Lookalikes.Match match = table.find(row[0]);
            boolean ok = match != null && match.site().equals(row[1]) && match.strong() == Boolean.parseBoolean(row[2]);
            System.out.println(row[0] + " -> " + match + (ok ? "" : "  WRONG"));
            wrong += ok ? 0 : 1;
        }
        System.exit(wrong == 0 ? 0 : 1);
    }
}
