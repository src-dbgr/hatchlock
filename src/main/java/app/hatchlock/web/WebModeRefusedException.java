package app.hatchlock.web;

import java.io.IOException;

/**
 * The browser app does not start on this system (docs/concepts/unlock-and-recovery.md, section
 * 6.8); the command line still works. {@link #page()} explains why.
 */
public final class WebModeRefusedException extends IOException {

    private final ExplanationPage page;

    WebModeRefusedException(ExplanationPage page, Throwable cause) {
        super(page.text(), cause);
        this.page = page;
    }

    /** What the user sees: printed, and opened as a local page. */
    public ExplanationPage page() {
        return page;
    }
}
