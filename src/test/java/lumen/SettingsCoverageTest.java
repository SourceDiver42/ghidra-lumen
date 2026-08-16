package lumen;

import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.Assert.assertEquals;
import static org.junit.Assume.assumeTrue;

/**
 * Checks that every setting the plugin registers is also loaded and saved by the dialog.
 *
 * The failure this prevents is quiet: add an option, wire it into the plugin, forget the
 * dialog, and it still works from Edit &rarr; Tool Options while appearing absent from the
 * UI. Worse, an option the dialog loads but never saves is reset to its default every time
 * the user presses OK. Neither shows up as an error anywhere.
 *
 * The dialog itself cannot be exercised in tests — constructing it needs a live PluginTool —
 * so this reads the sources instead. That is unusual, but the alternative is no coverage at
 * all of the one thing that actually goes wrong here.
 */
public class SettingsCoverageTest {

    private static final Path PLUGIN = Path.of("src/main/java/lumen/LumenPlugin.java");
    private static final Path DIALOG = Path.of("src/main/java/lumen/LumenSettingsDialog.java");

    @Test
    public void everyRegisteredOptionIsLoadedAndSavedByTheDialog() throws IOException {
        // Only meaningful when run from the project root, e.g. under Gradle.
        assumeTrue("sources not reachable from " + Path.of("").toAbsolutePath(),
            Files.isReadable(PLUGIN) && Files.isReadable(DIALOG));

        String plugin = Files.readString(PLUGIN, StandardCharsets.UTF_8);
        String dialog = Files.readString(DIALOG, StandardCharsets.UTF_8);

        Set<String> declared = match(plugin, "static final String (OPT_\\w+)\\s*=");
        Set<String> registered = match(plugin, "registerOption\\((OPT_\\w+)");
        Set<String> loaded = match(dialog, "opts\\.get\\w+\\(LumenPlugin\\.(OPT_\\w+)");
        Set<String> saved = match(dialog, "opts\\.set\\w+\\(LumenPlugin\\.(OPT_\\w+)");

        assertEquals("options declared but never registered", Set.of(), minus(declared, registered));
        assertEquals("options registered but missing from the settings dialog",
            Set.of(), minus(registered, loaded));
        assertEquals("options the dialog shows but never saves — pressing OK would reset them",
            Set.of(), minus(loaded, saved));
        assertEquals("options the dialog saves but never loads — it would write a stale value",
            Set.of(), minus(saved, loaded));
    }

    private static Set<String> match(String text, String regex) {
        Set<String> found = new LinkedHashSet<>();
        Matcher m = Pattern.compile(regex).matcher(text);
        while (m.find()) {
            found.add(m.group(1));
        }
        return found;
    }

    private static Set<String> minus(Set<String> a, Set<String> b) {
        Set<String> result = new LinkedHashSet<>(a);
        result.removeAll(b);
        return result;
    }
}
