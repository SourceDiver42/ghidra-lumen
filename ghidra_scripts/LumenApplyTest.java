/* ###
 * Applies a synthetic Lumina metadata blob to a real function, end to end.
 *
 * This is a manual smoke test for the decode-and-apply path, covering the part the JUnit
 * suite cannot: the JUnit tests verify the parsers against the reference implementation,
 * but they never touch a Program. This does, so it catches the Ghidra-side mistakes —
 * wrong parameter storage, comments landing at the wrong address, stack offsets converted
 * the wrong way round.
 *
 * Headless:
 *   analyzeHeadless /tmp lumen-test -import /bin/ls \
 *       -scriptPath <repo>/ghidra_scripts -postScript LumenApplyTest.java
 *
 * Or run it from the Script Manager with any program open.
 */
//@category Lumen
//@menupath Tools.Lumen.Run Apply Self-Test

import ghidra.app.script.GhidraScript;
import ghidra.app.services.DataTypeManagerService;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Variable;

import lumen.ida.FuncMetadata;
import lumen.ida.MetadataParser;
import lumen.translate.ApplyOptions;
import lumen.translate.ApplyResult;
import lumen.translate.MetadataApplier;

import java.util.HexFormat;

public class LumenApplyTest extends GhidraScript {

    /**
     * A blob carrying every chunk kind we can apply: an "int __cdecl f(int a, char *b)"
     * prototype with named parameters, both function comments, two instruction comments,
     * an anterior/posterior pair, and a frame with two named locals.
     */
    private static final String BLOB =
        "010d000c300703070a32000261026203154c756d656e20656e642d746f2d656e64207465737404"
      + "0f72657065617461626c65206e6f7465051a000008617420656e747279040d666f75722062797465"
      + "7320696e071f00000d616e746572696f72206c696e650e706f73746572696f72206c696e65092021"
      + "0001000802516d795f6c6f63616c0019000500516d795f6275660011000900";

    @Override
    protected void run() throws Exception {
        Function target = findTarget();
        if (target == null) {
            printerr("No suitable function found — run this on an analyzed program.");
            return;
        }

        println("Target: " + target.getName() + " @ " + target.getEntryPoint()
            + " (" + target.getBody().getNumAddresses() + " bytes)");
        println("Before: " + target.getPrototypeString(false, true));

        FuncMetadata md = MetadataParser.parse(HexFormat.of().parseHex(BLOB));
        if (!md.warnings.isEmpty()) {
            printerr("Decode warnings: " + md.warnings);
            return;
        }
        println("Decoded: prototype=" + md.prototype
            + ", paramNames=" + md.parameterNames
            + ", insnComments=" + md.insnComments.size()
            + ", frameVars=" + (md.frame == null ? 0 : md.frame.vars.size()));

        ApplyOptions options = new ApplyOptions();
        // The point of the exercise is to see everything land, so do not let the
        // protect-user-data default silently skip parts of it.
        options.overwriteUserDefined = true;

        DataTypeManagerService dtService = (state.getTool() != null)
            ? state.getTool().getService(DataTypeManagerService.class) : null;
        MetadataApplier applier = new MetadataApplier(currentProgram, dtService, options);

        ApplyResult result = new ApplyResult();
        int txId = currentProgram.startTransaction("Lumen self-test");
        boolean commit = false;
        try {
            applier.apply(target, "lumen_selftest_function", md, result);
            commit = true;
        } finally {
            currentProgram.endTransaction(txId, commit);
        }

        println("Applied: " + result.summary());
        for (String w : result.warnings) {
            println("  warning: " + w);
        }

        println("After:  " + target.getPrototypeString(false, true));
        println("  calling convention: " + target.getCallingConventionName());
        println("  plate comment:      " + target.getComment());
        println("  repeatable comment: " + target.getRepeatableComment());
        println("  EOL @ entry:        "
            + currentProgram.getListing().getComment(CommentType.EOL, target.getEntryPoint()));
        println("  PRE @ entry:        "
            + currentProgram.getListing().getComment(CommentType.PRE, target.getEntryPoint()));
        for (Variable v : target.getLocalVariables()) {
            println("  local: " + v.getName() + " : " + v.getDataType().getDisplayName()
                + " @ " + v.getVariableStorage());
        }

        check(result.namesApplied == 1, "function was renamed");
        check(result.prototypesApplied == 1, "prototype was applied");
        check(target.getParameterCount() == 2, "two parameters present");
        check("a".equals(target.getParameter(0).getName()), "first parameter is named 'a'");
        check("b".equals(target.getParameter(1).getName()), "second parameter is named 'b'");
        check(result.commentsApplied >= 5, "comments were applied (got "
            + result.commentsApplied + ")");
        check(result.stackVarsApplied == 2, "two stack variables were applied (got "
            + result.stackVarsApplied + ")");
    }

    /** The first non-thunk function with a body big enough for the test offsets. */
    private Function findTarget() {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (!f.isThunk() && !f.isExternal() && f.getBody().getNumAddresses() >= 16) {
                return f;
            }
        }
        return null;
    }

    private void check(boolean ok, String what) {
        println((ok ? "  PASS  " : "  FAIL  ") + what);
    }
}
