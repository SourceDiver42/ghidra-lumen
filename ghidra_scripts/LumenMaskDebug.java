/* ###
 * Prints, per operand, why the normalised hasher does or does not mask it.
 *
 * Written because _start kept hashing as though its absolute immediate were unmasked even
 * though the rule to mask it was in place -- the predicate has several exits and reasoning
 * about which one fired was slower than printing it.
 */
//@category Lumen
//@menupath Tools.Lumen.Debug Masking

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;

public class LumenMaskDebug extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        Address start = currentProgram.getAddressFactory()
            .getAddress(args.length > 0 ? args[0] : "00401090");
        Function f = currentProgram.getFunctionManager().getFunctionContaining(start);
        if (f == null) {
            printerr("no function at " + start);
            return;
        }
        AddressSetView body = f.getBody();
        println("function " + f.getName() + " body=" + body.getNumAddresses() + " bytes");

        Instruction insn = getInstructionAt(f.getEntryPoint());
        while (insn != null && body.contains(insn.getAddress())) {
            for (int i = 0; i < insn.getNumOperands(); i++) {
                String verdict = explain(insn, i, body);
                if (verdict != null) {
                    println("  " + insn.getAddress() + "  " + insn + "   op" + i + ": " + verdict);
                }
            }
            insn = insn.getNext();
        }
    }

    /** Mirrors NormalizedMd5Hasher.shouldMaskOperand, reporting which branch decides. */
    private String explain(Instruction insn, int op, AddressSetView body) {
        boolean encodes = false;
        for (Object o : insn.getOpObjects(op)) {
            if (o instanceof Address || o instanceof Scalar) {
                encodes = true;
            }
        }
        if (!encodes) {
            return "keep (register-only operand, encodes no address)";
        }
        for (Object o : insn.getOpObjects(op)) {
            if (o instanceof Address) {
                return "MASK? " + !body.contains((Address) o) + " (Address operand, early return)";
            }
        }
        for (Reference r : insn.getOperandReferences(op)) {
            Address to = r.getToAddress();
            if (to == null || to.isStackAddress() || to.isRegisterAddress()) {
                continue;
            }
            RefType t = r.getReferenceType();
            if (t.isData() || t.isIndirect()) {
                return "MASK (ref " + t + " isData/isIndirect)";
            }
            if (t.isFlow() && !body.contains(to)) {
                return "MASK (ref " + t + " flow leaving function)";
            }
        }
        for (Object o : insn.getOpObjects(op)) {
            if (!(o instanceof Scalar)) {
                continue;
            }
            long v = ((Scalar) o).getUnsignedValue();
            if (v == 0) {
                continue;
            }
            String detail = "scalar 0x" + Long.toHexString(v);
            try {
                Address a = insn.getMinAddress().getNewAddress(v);
                boolean in = currentProgram.getMemory().contains(a);
                return (in ? "MASK" : "keep") + " (" + detail + " -> " + a
                    + ", memory.contains=" + in + ")";
            } catch (Exception e) {
                return "keep (" + detail + " -> " + e.getClass().getSimpleName() + ")";
            }
        }
        return null;
    }
}
