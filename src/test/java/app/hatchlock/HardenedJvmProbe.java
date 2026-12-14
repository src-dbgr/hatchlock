package app.hatchlock;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Prints what {@link HardenedJvm} sees in this JVM, one {@code key=value} per line (see {@link HardenedJvmTest}):
 * whether the flags were requested, what is weaker, which option variables are set, and what {@code verify} says.
 */
public final class HardenedJvmProbe {

    private HardenedJvmProbe() {
    }

    public static void main(String[] args) {
        System.out.println("requested=" + HardenedJvm.isRequested());
        System.out.println("active=" + HardenedJvm.isActive());
        System.out.println("weakenings=" + String.join(";", HardenedJvm.weakenings()));
        System.out.println("variables=" + String.join(";", HardenedJvm.setOptionVariables(System.getenv())));
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        boolean ok = HardenedJvm.verify(System.getenv(), new PrintStream(err, true, UTF_8));
        System.out.println("verify=" + ok);
        System.out.println("message=" + err.toString(UTF_8).strip().replace('\n', ' '));
    }
}
