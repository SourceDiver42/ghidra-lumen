package lumen;

import lumen.ida.FuncMetadata;
import lumen.ida.MetadataParser;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/**
 * Pulls raw metadata blobs from a Lumina server and writes them to disk.
 *
 * <p>This exists to collect the one thing this project has never had: metadata that IDA
 * actually produced. The parsers are verified against a reimplementation of IDA rather than
 * against IDA, and the fingerprint is unverified entirely. A handful of real records fixes
 * both — the blobs become test vectors, and the fingerprints become (function bytes → hash)
 * pairs to develop an IDA-compatible hasher against.
 *
 * <p><b>Why you cannot just point this at your own program's fingerprints.</b> A public
 * server's records are keyed by the fingerprints <i>IDA</i> computed. Ours do not match, so
 * querying with hashes from {@code lumen.hash} returns nothing no matter how much data the
 * server holds. The fingerprints have to come from the server itself. The lumen server's
 * web API lists them for a binary you have locally:
 *
 * <pre>
 *   curl -s http://&lt;server&gt;:8082/api/files/&lt;md5-of-the-binary&gt; \
 *     | python3 -c 'import json,sys; [print(f["hash"]) for f in json.load(sys.stdin)]' \
 *     &gt; hashes.txt
 *
 *   java -cp &lt;classpath&gt; lumen.LuminaHarvester &lt;host&gt; &lt;port&gt; hashes.txt out/
 * </pre>
 *
 * Load that same binary in Ghidra and the fingerprints in {@code hashes.txt} line up with
 * functions you can compute hashes for — which is exactly the comparison the hasher needs.
 *
 * <p><b>This never pushes.</b> It only reads. Publishing test data to a shared server would
 * pollute it for the people relying on it.
 */
public final class LuminaHarvester {

    private LuminaHarvester() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: LuminaHarvester <host> <port> <hashes-file> [out-dir] "
                + "[user] [pass] [--no-tls]");
            System.err.println("  hashes-file: one 32-char hex MD5 per line; # comments allowed");
            System.err.println("  --no-tls   : plain TCP. Needed for a server run without a");
            System.err.println("               certificate, which is the simplest way to accept");
            System.err.println("               IDA 9.x clients (LUMINA_TLS=false).");
            System.exit(2);
        }

        boolean useTls = true;
        List<String> positional = new ArrayList<>();
        for (String arg : args) {
            if ("--no-tls".equals(arg) || "--plain".equals(arg)) {
                useTls = false;
            } else {
                positional.add(arg);
            }
        }
        args = positional.toArray(new String[0]);

        String host = args[0];
        int port = Integer.parseInt(args[1]);
        Path hashFile = Path.of(args[2]);
        Path outDir = Path.of(args.length > 3 ? args[3] : "harvested");
        String user = args.length > 4 ? args[4] : "guest";
        String pass = args.length > 5 ? args[5] : "guest";

        List<byte[]> hashes = readHashes(hashFile);
        if (hashes.isEmpty()) {
            System.err.println("no hashes in " + hashFile);
            System.exit(1);
        }
        System.out.println("Querying " + host + ":" + port + " (" + (useTls ? "TLS" : "plain TCP")
            + ") for " + hashes.size() + " fingerprint(s)");

        List<FunctionInfo> query = new ArrayList<>(hashes.size());
        for (byte[] h : hashes) {
            query.add(new FunctionInfo(null, "", 0, h));
        }

        LumenClient client = new LumenClient(host, port, useTls, true, user, pass);
        List<PulledFunction> results;
        try {
            client.connect();
            results = client.pullFunctions(query);
        } finally {
            client.disconnect();
        }

        Files.createDirectories(outDir);
        StringBuilder manifest = new StringBuilder("[\n");
        int found = 0;
        int decoded = 0;

        for (int i = 0; i < results.size(); i++) {
            PulledFunction pf = results.get(i);
            if (!pf.found) {
                continue;
            }
            found++;
            String hex = HexFormat.of().formatHex(hashes.get(i));
            byte[] blob = pf.metadata != null ? pf.metadata : new byte[0];

            if (blob.length > 0) {
                Files.write(outDir.resolve(hex + ".bin"), blob);
            }

            String status;
            try {
                FuncMetadata md = MetadataParser.parse(blob);
                status = md.warnings.isEmpty()
                    ? "decoded ok" + describe(md)
                    : "WARNINGS " + md.warnings;
                if (md.warnings.isEmpty()) {
                    decoded++;
                }
            } catch (Exception e) {
                status = "DECODE FAILED " + e.getClass().getSimpleName() + ": " + e.getMessage();
            }

            System.out.printf("  %s  %-40s %5d bytes  %s%n",
                hex, truncate(pf.name, 40), blob.length, status);

            manifest.append("  {\"hash\": \"").append(hex)
                    .append("\", \"name\": ").append(quote(pf.name))
                    .append(", \"len\": ").append(pf.length)
                    .append(", \"popularity\": ").append(pf.popularity)
                    .append(", \"metadata\": \"").append(HexFormat.of().formatHex(blob))
                    .append("\"},\n");
        }

        if (manifest.length() > 2) {
            manifest.setLength(manifest.length() - 2);
        }
        manifest.append("\n]\n");
        Files.writeString(outDir.resolve("manifest.json"), manifest.toString(),
            StandardCharsets.UTF_8);

        System.out.println();
        System.out.println("queried  : " + results.size());
        System.out.println("found    : " + found);
        System.out.println("decoded  : " + decoded + " cleanly");
        System.out.println("written  : " + outDir.toAbsolutePath());
        if (found > 0 && decoded < found) {
            System.out.println();
            System.out.println("Blobs that did not decode cleanly are the valuable ones — they are");
            System.out.println("where this parser and IDA actually disagree. Add them to the corpus.");
        }
    }

    private static String describe(FuncMetadata md) {
        StringBuilder sb = new StringBuilder(" (");
        if (md.prototype != null) sb.append("prototype ");
        if (md.funcComment != null) sb.append("comment ");
        if (!md.insnComments.isEmpty()) sb.append(md.insnComments.size()).append("-insn-cmt ");
        if (md.frame != null) sb.append("frame(").append(md.frame.vars.size()).append(") ");
        if (!md.unknownChunks.isEmpty()) sb.append("unknown-chunks").append(md.unknownChunks.keySet());
        return sb.append(')').toString().replace(" )", ")");
    }

    private static List<byte[]> readHashes(Path file) throws IOException {
        List<byte[]> out = new ArrayList<>();
        for (String raw : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String line = raw.trim();
            int hash = line.indexOf('#');
            if (hash >= 0) {
                line = line.substring(0, hash).trim();
            }
            if (line.isEmpty()) {
                continue;
            }
            line = line.replace(":", "").replace(" ", "");
            if (line.length() != 32) {
                System.err.println("skipping malformed fingerprint: " + raw);
                continue;
            }
            out.add(HexFormat.of().parseHex(line));
        }
        return out;
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max - 1) + "…";
    }

    private static String quote(String s) {
        if (s == null) {
            return "null";
        }
        return '"' + s.replace("\\", "\\\\").replace("\"", "\\\"") + '"';
    }
}
