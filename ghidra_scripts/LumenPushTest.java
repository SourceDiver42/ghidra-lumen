/* ###
 * Round-trips a function's metadata out of Ghidra and back, end to end.
 *
 * LumenApplyTest covers the pull direction: blob -> Ghidra. This covers the push direction
 * and the join between them. It applies a known blob to a real function, extracts the
 * result back out through MetadataExtractor, encodes it, decodes it again, and checks that
 * everything survived. That exercises the parts no unit test can reach — reading comments
 * back off code units, and inverting the IDA/Ghidra stack frame conversion.
 *
 * Headless:
 *   analyzeHeadless /tmp lumen-test -import /bin/ls \
 *       -scriptPath <repo>/ghidra_scripts -postScript LumenPushTest.java
 *
 * Or run it from the Script Manager with any program open.
 */
//@category Lumen
//@menupath Tools.Lumen.Run Push Self-Test

import ghidra.app.script.GhidraScript;
import ghidra.app.services.DataTypeManagerService;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;

import lumen.ida.FuncMetadata;
import lumen.ida.MetadataParser;
import lumen.ida.MetadataWriter;
import lumen.ida.TypeCodes;
import lumen.translate.ApplyOptions;
import lumen.translate.ApplyResult;
import lumen.translate.ExtractOptions;
import lumen.translate.MetadataApplier;
import lumen.translate.MetadataExtractor;

import java.util.HexFormat;

public class LumenPushTest extends GhidraScript {

    /** Same blob as LumenApplyTest: prototype, both function comments, insn comments, frame. */
    private static final String BLOB =
        "010d000c300703070a32000261026203154c756d656e20656e642d746f2d656e64207465737404"
      + "0f72657065617461626c65206e6f7465051a000008617420656e747279040d666f75722062797465"
      + "7320696e071f00000d616e746572696f72206c696e650e706f73746572696f72206c696e65092021"
      + "0001000802516d795f6c6f63616c0019000500516d795f6275660011000900";

    private int passed = 0;
    private int failed = 0;

    @Override
    protected void run() throws Exception {
        Function target = findTarget();
        if (target == null) {
            printerr("No suitable function found — run this on an analyzed program.");
            return;
        }
        println("Target: " + target.getName() + " @ " + target.getEntryPoint());

        // 1. Seed the function with known metadata.
        FuncMetadata seeded = MetadataParser.parse(HexFormat.of().parseHex(BLOB));
        DataTypeManagerService dtService = state.getTool() == null
            ? null : state.getTool().getService(DataTypeManagerService.class);

        ApplyOptions applyOptions = new ApplyOptions();
        applyOptions.overwriteUserDefined = true;
        applyOptions.applyAutoTypes = true;

        int tx = currentProgram.startTransaction("Lumen push self-test");
        try {
            new MetadataApplier(currentProgram, dtService, applyOptions)
                .apply(target, target.getName(), seeded, new ApplyResult());
        } finally {
            currentProgram.endTransaction(tx, true);
        }
        println("Seeded: " + target.getPrototypeString(false, true));

        // 2. Read it back out of Ghidra.
        ExtractOptions extractOptions = new ExtractOptions();
        extractOptions.includeAutoPrototypes = true;
        MetadataExtractor extractor = new MetadataExtractor(currentProgram, extractOptions);
        FuncMetadata extracted = extractor.extract(target);
        for (String w : extractor.getWarnings()) {
            printerr("  extract warning: " + w);
        }

        // 3. Encode and decode again — this is what a push then a pull would do.
        byte[] encoded = MetadataWriter.write(extracted);
        println("Encoded " + encoded.length + " bytes");
        // Printed so it can be pushed to a real server and checked against that server's
        // own decoder — see the verification notes in README.md.
        println("Blob: " + HexFormat.of().formatHex(encoded));
        FuncMetadata decoded = MetadataParser.parse(encoded);
        check("decode is clean", decoded.warnings.isEmpty(), String.valueOf(decoded.warnings));

        checkPrototype(decoded);
        checkComments(decoded);
        checkFrame(target, decoded);

        println("");
        println(failed == 0
            ? "ALL PASS (" + passed + " checks)"
            : failed + " FAILED, " + passed + " passed");
    }

    // -------------------------------------------------------------------------

    private void checkPrototype(FuncMetadata md) {
        if (md.prototype == null || md.prototype.func == null) {
            check("prototype survived", false, "prototype is null");
            return;
        }
        check("prototype survived", true, "");
        check("return type is int",
            md.prototype.func.returnType.baseType == TypeCodes.BT_INT32
                || md.prototype.func.returnType.baseType == TypeCodes.BT_INT,
            "got " + TypeCodes.baseTypeName(md.prototype.func.returnType.baseType));
        check("two parameters", md.prototype.func.args.size() == 2,
            "got " + md.prototype.func.args.size());
        check("parameter names preserved",
            md.parameterNames.size() == 2
                && "a".equals(md.parameterNames.get(0))
                && "b".equals(md.parameterNames.get(1)),
            "got " + md.parameterNames);
        check("second parameter is a pointer",
            md.prototype.func.args.size() > 1
                && md.prototype.func.args.get(1).type.baseType == TypeCodes.BT_PTR,
            "got " + (md.prototype.func.args.size() > 1
                ? TypeCodes.baseTypeName(md.prototype.func.args.get(1).type.baseType) : "n/a"));
    }

    private void checkComments(FuncMetadata md) {
        check("function comment", "Lumen end-to-end test".equals(md.funcComment),
            String.valueOf(md.funcComment));
        check("repeatable function comment",
            "repeatable note".equals(md.funcRepeatableComment),
            String.valueOf(md.funcRepeatableComment));

        check("two instruction comments", md.insnComments.size() == 2,
            "got " + md.insnComments.size() + " " + md.insnComments);
        if (md.insnComments.size() == 2) {
            check("first insn comment at offset 0",
                md.insnComments.get(0).offset == 0
                    && "at entry".equals(md.insnComments.get(0).text),
                md.insnComments.get(0).toString());
            check("second insn comment at offset 4",
                md.insnComments.get(1).offset == 4
                    && "four bytes in".equals(md.insnComments.get(1).text),
                md.insnComments.get(1).toString());
        }

        check("one extra comment pair", md.extraComments.size() == 1,
            "got " + md.extraComments.size());
        if (md.extraComments.size() == 1) {
            FuncMetadata.ExtraComment e = md.extraComments.get(0);
            check("anterior and posterior preserved",
                "anterior line".equals(e.anterior) && "posterior line".equals(e.posterior),
                e.anterior + " / " + e.posterior);
        }
    }

    /**
     * The frame is the interesting one: the extractor rebases Ghidra's offsets into IDA's
     * coordinates, so the check is that converting back lands on the same Ghidra offsets.
     */
    private void checkFrame(Function function, FuncMetadata md) {
        if (md.frame == null) {
            check("frame survived", false, "frame is null");
            return;
        }
        check("frame survived", true, "");

        StackFrame stack = function.getStackFrame();
        long base = md.frame.localSize + md.frame.savedRegsSize;
        int rao = stack.getReturnAddressOffset();

        int matched = 0;
        for (FuncMetadata.FrameVar fv : md.frame.vars) {
            long ghidraOffset = fv.offset - base + rao;
            Variable existing = stack.getVariableContaining((int) ghidraOffset);
            boolean ok = existing != null && existing.getStackOffset() == ghidraOffset
                && fv.name != null && fv.name.equals(existing.getName());
            if (ok) {
                matched++;
            } else {
                printerr("  frame var " + fv.name + " ida@" + fv.offset
                    + " -> ghidra@" + ghidraOffset + " did not match "
                    + (existing == null ? "any variable" : existing.getName()
                        + "@" + existing.getStackOffset()));
            }
        }
        check("frame variables round-trip to the same Ghidra offsets",
            matched == md.frame.vars.size() && matched > 0,
            matched + " of " + md.frame.vars.size());

        boolean named = md.frame.vars.stream()
            .anyMatch(v -> "my_local".equals(v.name))
            && md.frame.vars.stream().anyMatch(v -> "my_buf".equals(v.name));
        check("frame variable names preserved", named, md.frame.vars.toString());
    }

    // -------------------------------------------------------------------------

    private void check(String what, boolean ok, String detail) {
        if (ok) {
            println("  PASS  " + what);
            passed++;
        } else {
            printerr("  FAIL  " + what + " — " + detail);
            failed++;
        }
    }

    /** The first non-thunk function with a real body and room for the test's offsets. */
    private Function findTarget() {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (!f.isThunk() && !f.isExternal() && f.getBody().getNumAddresses() >= 16) {
                return f;
            }
        }
        return null;
    }
}
