/* ###
 * Diagnostic: prints the references and symbols an instruction's operands resolve to.
 *
 * Used to work out what NormalizedMd5Hasher can see when it decides whether an operand is
 * address-dependent, and what stable name (if any) is reachable from it.
 *
 * Headless:
 *   analyzeHeadless /tmp p -import /usr/bin/ninja -scriptPath <repo>/ghidra_scripts \
 *       -postScript LumenRefProbe.java 00105798
 */
//@category Lumen
//@menupath Tools.Lumen.Probe Operand References

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

public class LumenRefProbe extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            printerr("usage: LumenRefProbe <hex-address> [...]");
            return;
        }

        for (String arg : args) {
            Address start = currentProgram.getAddressFactory().getAddress(arg);
            Function f = currentProgram.getFunctionManager().getFunctionContaining(start);
            println("=== " + arg + "  function=" + (f == null ? "<none>" : f.getName()) + " ===");

            Instruction insn = getInstructionAt(start);
            for (int k = 0; k < 6 && insn != null; k++) {
                println("  " + insn.getAddress() + "  " + insn);
                for (int i = 0; i < insn.getNumOperands(); i++) {
                    ghidra.program.model.lang.Mask vm = null;
                    try { vm = insn.getPrototype().getOperandValueMask(i); } catch (Exception ignored) {}
                    StringBuilder sb = new StringBuilder("      op" + i
                        + " valueMask=" + (vm == null ? "NULL"
                            : java.util.HexFormat.of().formatHex(vm.getBytes()))
                        + " objs=[");
                    for (Object o : insn.getOpObjects(i)) {
                        sb.append(o.getClass().getSimpleName()).append(':').append(o).append(' ');
                    }
                    sb.append("] refs=[");
                    for (Reference r : insn.getOperandReferences(i)) {
                        sb.append(r.getReferenceType()).append("->").append(r.getToAddress());
                        Symbol s = currentProgram.getSymbolTable()
                            .getPrimarySymbol(r.getToAddress());
                        if (s != null) {
                            sb.append('(').append(s.getName())
                              .append(",src=").append(s.getSource())
                              .append(",ext=").append(s.isExternal()).append(')');
                        }
                        // Follow one hop: a GOT slot points at the real import.
                        for (Reference onward : currentProgram.getReferenceManager()
                                .getReferencesFrom(r.getToAddress())) {
                            Symbol t = currentProgram.getSymbolTable()
                                .getPrimarySymbol(onward.getToAddress());
                            sb.append(" =>").append(onward.getReferenceType())
                              .append(':').append(t == null ? "?" : t.getName())
                              .append(t != null ? ",ext=" + t.isExternal() : "");
                        }
                        sb.append(' ');
                    }
                    println(sb.append(']').toString());
                }
                insn = insn.getNext();
            }
        }
    }
}
