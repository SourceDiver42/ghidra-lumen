/* ###
 * Pre-script that turns on the analyzers which find code Ghidra otherwise leaves alone.
 *
 * Ghidra under-bounds functions relative to IDA -- on one sample, 22 cloned functions each
 * had 121 bytes of tail that Ghidra never disassembled, while IDA had. Since the fingerprint
 * covers the whole function and masks instruction operands, bytes left as raw data hash
 * differently no matter how correct the masking rules are. Closing that gap is an analysis
 * problem, not a hashing one.
 *
 * Use as a pre-script so the options apply before analysis runs:
 *   analyzeHeadless <proj> <name> -import <binary> \
 *       -scriptPath <repo>/ghidra_scripts -preScript LumenAggressiveAnalysis.java
 */
//@category Lumen
//@menupath Tools.Lumen.Enable Aggressive Analysis

import ghidra.app.script.GhidraScript;

public class LumenAggressiveAnalysis extends GhidraScript {

    /** Analyzers that find instructions Ghidra's conservative defaults skip. */
    private static final String[] ENABLE = {
        "Aggressive Instruction Finder",
        "Decompiler Switch Analysis",
        "Non-Returning Functions - Discovered",
        "Function Start Search After Code",
        "Function Start Search After Data",
        "Shared Return Calls",
    };

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            printerr("no program");
            return;
        }
        for (String name : ENABLE) {
            try {
                setAnalysisOption(currentProgram, name, "true");
                println("enabled: " + name);
            } catch (Exception e) {
                printerr("could not enable " + name + ": " + e.getMessage());
            }
        }
    }
}
