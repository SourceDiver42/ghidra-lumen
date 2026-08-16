package lumen;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import lumen.ida.FuncMetadata;
import lumen.ida.MetadataParser;
import lumen.ida.MetadataWriter;
import lumen.ida.TInfoWriter;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Runs every metadata blob in an IDA dump through the decoder and reports what breaks.
 *
 * Point it at the JSON written by {@code tools/ida_dump_metadata.py}. Up to now the parsers
 * have only ever been tested against ubcctf/lumina_structs — a reimplementation of IDA, not
 * IDA — so this is the first thing that can tell us whether the port is actually right.
 *
 * <pre>
 *   java -cp &lt;classpath&gt; lumen.IdaCorpusCheck path/to/binary.lumina.json [--verbose]
 * </pre>
 *
 * The interesting output is the failure list. A blob that does not decode, or decodes with
 * warnings, is a place where this implementation and IDA genuinely disagree — which is
 * exactly what the golden corpus could never show.
 */
public final class IdaCorpusCheck {

    private IdaCorpusCheck() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: IdaCorpusCheck <dump.json> [--verbose]");
            System.exit(2);
        }
        boolean verbose = Arrays.asList(args).contains("--verbose");
        Path path = Path.of(args[0]);

        JsonObject root;
        try (Reader r = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            root = new Gson().fromJson(r, JsonObject.class);
        }

        describe(root);

        JsonArray functions = root.getAsJsonArray("functions");
        if (functions == null || functions.isEmpty()) {
            System.err.println("no functions in the dump");
            System.exit(1);
        }

        int withBlob = 0, clean = 0, warned = 0, failed = 0, reencoded = 0, identical = 0;
        Map<String, Integer> warnings = new LinkedHashMap<>();
        Map<String, Integer> failures = new LinkedHashMap<>();
        Map<Integer, Integer> chunkKinds = new LinkedHashMap<>();
        List<String> mismatches = new ArrayList<>();

        for (JsonElement el : functions) {
            JsonObject f = el.getAsJsonObject();
            String hex = str(f, "metadata");
            if (hex == null || hex.isEmpty()) {
                continue;
            }
            withBlob++;
            String name = str(f, "name");
            byte[] blob = HexFormat.of().parseHex(hex);

            FuncMetadata md;
            try {
                md = MetadataParser.parse(blob);
            } catch (Exception e) {
                failed++;
                tally(failures, e.getClass().getSimpleName() + ": " + e.getMessage());
                if (verbose) {
                    System.out.println("  FAIL   " + name + "  " + hex);
                }
                continue;
            }

            countChunks(md, chunkKinds);

            if (md.warnings.isEmpty()) {
                clean++;
            } else {
                warned++;
                for (String w : md.warnings) {
                    tally(warnings, generalise(w));
                }
                if (verbose) {
                    System.out.println("  WARN   " + name + "  " + md.warnings);
                }
            }

            // Re-encoding is the sharper test: it proves we understood every field well
            // enough to put it back, not just well enough to skip past it.
            try {
                byte[] again = MetadataWriter.write(md);
                reencoded++;
                if (Arrays.equals(blob, again)) {
                    identical++;
                } else if (mismatches.size() < 10) {
                    mismatches.add(name + "\n    ida: " + hex + "\n    ours: "
                        + HexFormat.of().formatHex(again));
                }
            } catch (TInfoWriter.UnsupportedTypeException e) {
                tally(warnings, "not re-encodable: " + e.getMessage());
            } catch (Exception e) {
                tally(failures, "re-encode " + e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }

        System.out.println();
        System.out.println("blobs present     : " + withBlob);
        System.out.println("  decoded cleanly : " + clean);
        System.out.println("  decoded, warned : " + warned);
        System.out.println("  failed to decode: " + failed);
        System.out.println("re-encoded        : " + reencoded
            + "  (byte-identical: " + identical + ")");

        report("Chunk kinds seen", chunkKinds);
        report("Warnings", warnings);
        report("Failures", failures);

        if (!mismatches.isEmpty()) {
            System.out.println();
            System.out.println("Re-encode mismatches (first " + mismatches.size() + "):");
            for (String m : mismatches) {
                System.out.println("  " + m);
            }
        }

        System.out.println();
        if (failed == 0 && warned == 0) {
            System.out.println("Every IDA-authored blob decoded cleanly.");
        } else {
            System.out.println("Disagreements found — these are the real bugs the synthetic");
            System.out.println("corpus could not reach. Add them as vectors and fix.");
        }
    }

    private static void describe(JsonObject root) {
        System.out.println("file      : " + str(root, "input_file"));
        System.out.println("md5       : " + str(root, "input_md5"));
        System.out.println("IDA       : " + str(root, "ida_version")
            + "   proc=" + str(root, "procname") + "   64bit=" + root.get("is_64bit"));
        JsonObject counts = root.getAsJsonObject("counts");
        if (counts != null) {
            System.out.println("counts    : " + counts);
        }
        JsonElement fields = root.get("field_report");
        if (fields != null && !fields.isJsonNull()) {
            System.out.println("api       : " + fields);
        }
        JsonArray notes = root.getAsJsonArray("notes");
        if (notes != null && !notes.isEmpty()) {
            System.out.println("notes     :");
            for (JsonElement n : notes) {
                System.out.println("    " + n.getAsString());
            }
        }
    }

    private static void countChunks(FuncMetadata md, Map<Integer, Integer> kinds) {
        if (md.prototype != null)              bump(kinds, FuncMetadata.MD_TYPE_INFO);
        if (md.vdElapsed != null)              bump(kinds, FuncMetadata.MD_VD_ELAPSED);
        if (md.funcComment != null)            bump(kinds, FuncMetadata.MD_FUNC_CMT);
        if (md.funcRepeatableComment != null)  bump(kinds, FuncMetadata.MD_FUNC_REPCMT);
        if (!md.insnComments.isEmpty())        bump(kinds, FuncMetadata.MD_INSN_CMT);
        if (!md.insnRepeatableComments.isEmpty()) bump(kinds, FuncMetadata.MD_INSN_REPCMT);
        if (!md.extraComments.isEmpty())       bump(kinds, FuncMetadata.MD_EXTRA_CMT);
        if (!md.stackPoints.isEmpty())         bump(kinds, FuncMetadata.MD_USER_STKPNTS);
        if (md.frame != null)                  bump(kinds, FuncMetadata.MD_FRAME_DESC);
        if (!md.operandReprs.isEmpty())        bump(kinds, FuncMetadata.MD_INSN_OPREPRS);
        for (Integer unknown : md.unknownChunks.keySet()) {
            bump(kinds, unknown);
        }
    }

    private static void bump(Map<Integer, Integer> m, int k) {
        m.merge(k, 1, Integer::sum);
    }

    private static void tally(Map<String, Integer> m, String k) {
        m.merge(k == null ? "null" : k, 1, Integer::sum);
    }

    /** Strips offsets and sizes so the same underlying cause groups into one line. */
    private static String generalise(String warning) {
        return warning.replaceAll("\\d+", "N");
    }

    private static void report(String title, Map<?, Integer> m) {
        if (m.isEmpty()) {
            return;
        }
        System.out.println();
        System.out.println(title + ":");
        m.entrySet().stream()
            .sorted((a, b) -> b.getValue() - a.getValue())
            .limit(20)
            .forEach(e -> System.out.println("  " + e.getValue() + "x  " + e.getKey()));
    }

    private static String str(JsonObject o, String key) {
        JsonElement e = o.get(key);
        return e == null || e.isJsonNull() ? null : e.getAsString();
    }
}
