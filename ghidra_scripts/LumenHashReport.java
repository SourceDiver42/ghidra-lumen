/* ###
 * Prints every fingerprint algorithm's result for each named function.
 *
 * Run it over two builds of the same source and diff the output: a hasher that normalises
 * correctly produces the same fingerprint for the same function in both, while the raw
 * hasher does not. That is the whole claim behind NormalizedMd5Hasher, and this is how to
 * check it without needing IDA.
 *
 * Headless:
 *   analyzeHeadless /tmp lumen-test -import ./binA \
 *       -scriptPath <repo>/ghidra_scripts -postScript LumenHashReport.java
 */
//@category Lumen
//@menupath Tools.Lumen.Report Fingerprints

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

import lumen.hash.FunctionHasher;
import lumen.hash.HasherRegistry;

import java.util.HexFormat;
import java.util.Map;

public class LumenHashReport extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Map<String, FunctionHasher> hashers = HasherRegistry.all();

        // Pass "all" to include auto-named functions. Useful for measuring collisions on a
        // stripped binary, where almost everything is FUN_xxx; leave it off when comparing
        // two builds, since those names are per-address and would not line up anyway.
        boolean includeDefaultNames = false;
        for (String arg : getScriptArgs()) {
            includeDefaultNames |= "all".equalsIgnoreCase(arg);
        }

        // Ghidra will not disassemble a section it does not consider executable, so a
        // ground-truth function can be absent entirely. Create the missing ones rather than
        // silently verifying fewer fingerprints than we think.
        for (String addrText : GROUND_TRUTH.keySet()) {
            Address a = currentProgram.getAddressFactory().getAddress(addrText);
            if (a == null || currentProgram.getFunctionManager().getFunctionAt(a) != null) {
                continue;
            }
            try {
                disassemble(a);
                if (createFunction(a, null) != null) {
                    println("created missing ground-truth function at " + addrText);
                }
            } catch (Exception e) {
                printerr("could not create function at " + addrText + ": " + e.getMessage());
            }
        }

        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.isThunk() || f.isExternal()) {
                continue;
            }
            if (!includeDefaultNames && f.getSymbol().getSource() == SourceType.DEFAULT) {
                continue;
            }
            // Entry address first: IDA and Ghidra disagree on names (entry vs _start,
            // _DT_INIT vs _init), so the address is the only reliable join key.
            StringBuilder line = new StringBuilder(
                "FN " + f.getEntryPoint() + " " + f.getName());
            for (Map.Entry<String, FunctionHasher> e : hashers.entrySet()) {
                line.append(' ').append(e.getKey()).append('=')
                    .append(HexFormat.of().formatHex(e.getValue().hash(f, currentProgram)));
            }
            line.append(" bytes=").append(f.getBody().getNumAddresses());
            println(line.toString());

            checkAgainstGroundTruth(f, hashers);
        }

        if (checked > 0) {
            println("");
            println("Ground truth: " + matched + "/" + checked
                + " known IDA fingerprints reproduced"
                + (regressed > 0 ? "   *** " + regressed + " REGRESSION(S) ***" : ""));
        }
    }

    private int checked = 0, matched = 0, regressed = 0;

    /**
     * Compares against fingerprints IDA itself produced.
     *
     * The expected values live in src/test/resources/lumen/hash/ida-fingerprints.json and
     * are keyed by entry address, because IDA and Ghidra disagree on names often enough
     * (entry vs _start, _DT_INIT vs _init) that matching on them would silently mispair.
     */
    private void checkAgainstGroundTruth(Function f, Map<String, FunctionHasher> hashers) {
        String addr = f.getEntryPoint().toString();
        String expected = GROUND_TRUTH.get(addr);
        if (expected == null) {
            return;
        }
        checked++;
        FunctionHasher h = hashers.get("normalized-md5");
        if (h == null) {
            return;
        }
        String got = HexFormat.of().formatHex(h.hash(f, currentProgram));
        if (got.equals(expected)) {
            matched++;
            println("      ^ MATCHES IDA fingerprint " + expected);
        } else {
            regressed++;
            printerr("      ^ REGRESSION: expected IDA " + expected + ", got " + got);
        }
    }

    /**
     * Addresses whose IDA fingerprint we reproduce, from the JSON corpus. Only entries
     * recorded as MATCH belong here — the known mismatches are tracked in the file but are
     * not regressions until they are fixed.
     */
    private static final Map<String, String> GROUND_TRUTH = Map.of(
        "00465420", "183eb1a83727c93dce811742ba046d6a",
        "00465438", "149f43baf81f2965b75a9553255334a5",
        "00401100", "337364cbfcd7d70820cfa07eea637119",
        "00401090", "cc82aa1f46ad93b88db728b49847e58b",
        "004010d0", "ae82eea70dbdccb92aaa826e9859fb5a",
        "00401140", "60d161704833b98e7cc0c32465f4c0c0");
}
