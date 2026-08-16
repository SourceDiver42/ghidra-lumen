/* ###
 * Runs the push encoder over every function in the program and reports what it could not
 * encode.
 *
 * The other self-tests use one function carrying a hand-built blob, which proves the
 * mechanism but says nothing about the variety of real analyser output — odd types, huge
 * frames, register-only locals, unnamed parameters. This walks the whole program, encodes
 * each function, decodes it again, and checks the result still matches. It is the cheapest
 * way to find out whether the encoder is ready for a real push.
 *
 * Headless:
 *   analyzeHeadless /tmp lumen-test -import /bin/ls \
 *       -scriptPath <repo>/ghidra_scripts -postScript LumenBulkTest.java
 */
//@category Lumen
//@menupath Tools.Lumen.Run Bulk Encode Test

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

import lumen.ida.FuncMetadata;
import lumen.ida.MetadataParser;
import lumen.ida.MetadataWriter;
import lumen.translate.ExtractOptions;
import lumen.translate.MetadataExtractor;

import java.util.LinkedHashMap;
import java.util.Map;

public class LumenBulkTest extends GhidraScript {

    @Override
    protected void run() throws Exception {
        ExtractOptions options = new ExtractOptions();
        options.includeAutoPrototypes = true;   // exercise as much as possible
        MetadataExtractor extractor = new MetadataExtractor(currentProgram, options);

        int total = 0, withMetadata = 0, encoded = 0, empty = 0;
        int protos = 0, comments = 0, frames = 0;
        long totalBytes = 0;
        Map<String, Integer> failures = new LinkedHashMap<>();
        Map<String, Integer> mismatches = new LinkedHashMap<>();

        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.isThunk() || f.isExternal()) {
                continue;
            }
            total++;

            FuncMetadata md;
            try {
                md = extractor.extract(f);
            } catch (Exception e) {
                tally(failures, "extract: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                continue;
            }

            if (!md.hasAnything()) {
                empty++;
                continue;
            }
            withMetadata++;
            if (md.prototype != null) protos++;
            if (md.funcComment != null || !md.insnComments.isEmpty()) comments++;
            if (md.frame != null) frames++;

            byte[] blob;
            try {
                blob = MetadataWriter.write(md);
            } catch (Exception e) {
                tally(failures, "encode: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                continue;
            }
            encoded++;
            totalBytes += blob.length;

            FuncMetadata back;
            try {
                back = MetadataParser.parse(blob);
            } catch (Exception e) {
                tally(failures, "decode: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                continue;
            }
            if (!back.warnings.isEmpty()) {
                tally(mismatches, "decode warning: " + back.warnings.get(0));
                continue;
            }

            // Re-encoding the decoded form must be stable, or the encoding is ambiguous.
            byte[] again = MetadataWriter.write(back);
            if (!java.util.Arrays.equals(blob, again)) {
                tally(mismatches, "not stable across a second encode");
            }
        }

        println("");
        println("Functions walked:        " + total);
        println("  nothing to publish:    " + empty);
        println("  produced metadata:     " + withMetadata
            + "  (prototypes " + protos + ", comments " + comments + ", frames " + frames + ")");
        println("  encoded successfully:  " + encoded);
        println("  total blob bytes:      " + totalBytes
            + (encoded > 0 ? "  (avg " + (totalBytes / encoded) + ")" : ""));

        report("Hard failures", failures);
        report("Round-trip mismatches", mismatches);

        Map<String, Integer> warnings = new LinkedHashMap<>();
        for (String w : extractor.getWarnings()) {
            // Strip the function name so the same cause groups together.
            int colon = w.indexOf(": ");
            tally(warnings, colon > 0 ? w.substring(colon + 2) : w);
        }
        report("Extractor warnings (function still pushed)", warnings);

        println("");
        println(failures.isEmpty() && mismatches.isEmpty()
            ? "CLEAN — every function encoded and round-tripped"
            : "ISSUES FOUND — see above");
    }

    private static void tally(Map<String, Integer> map, String key) {
        map.merge(key, 1, Integer::sum);
    }

    private void report(String title, Map<String, Integer> map) {
        if (map.isEmpty()) {
            return;
        }
        println("");
        println(title + ":");
        map.entrySet().stream()
            .sorted((a, b) -> b.getValue() - a.getValue())
            .limit(15)
            .forEach(e -> println("  " + e.getValue() + "x  " + e.getKey()));
    }
}
