package lumen.translate;

import java.util.ArrayList;
import java.util.List;

/** What an {@link MetadataApplier} run actually changed, for reporting back to the user. */
public final class ApplyResult {

    public int namesApplied;
    public int prototypesApplied;
    public int commentsApplied;
    public int stackVarsApplied;

    /** Functions where at least one element was skipped to protect user-defined markup. */
    public int skippedProtected;

    /** Non-fatal problems worth surfacing, capped so a bad pull cannot flood the log. */
    public final List<String> warnings = new ArrayList<>();

    private static final int MAX_WARNINGS = 200;
    private int suppressedWarnings;

    public void warn(String message) {
        if (warnings.size() < MAX_WARNINGS) {
            warnings.add(message);
        } else {
            suppressedWarnings++;
        }
    }

    public void warnAll(List<String> messages) {
        for (String m : messages) {
            warn(m);
        }
    }

    public int getSuppressedWarningCount() {
        return suppressedWarnings;
    }

    public boolean changedAnything() {
        return namesApplied > 0 || prototypesApplied > 0
            || commentsApplied > 0 || stackVarsApplied > 0;
    }

    public String summary() {
        return namesApplied + " names, " + prototypesApplied + " prototypes, "
            + commentsApplied + " comments, " + stackVarsApplied + " stack variables";
    }
}
