/* ###
 * Tries several fingerprint variants against known-correct IDA answers.
 *
 * NormalizedMd5Hasher reproduces IDA's fingerprint for some functions but not others, and
 * guessing at the difference is slow. This computes a handful of plausible variants for
 * every function with a recorded IDA fingerprint and reports which ones match, turning the
 * question into a lookup rather than an argument.
 *
 * The leading hypothesis it exists to test: NormalizedMd5Hasher folds referenced import
 * names and string contents into the digest, which is an invention of this project, not
 * something IDA is known to do. The functions that match IDA are ones with nothing to fold
 * in; the ones that fail reach imports through the GOT. If variant "no-tag" matches where
 * the current scheme fails, that extra term is simply wrong and should be removed.
 *
 * Headless:
 *   analyzeHeadless <proj> <name> -process <binary> \
 *       -scriptPath <repo>/ghidra_scripts -postScript LumenHashSolver.java
 */
//@category Lumen
//@menupath Tools.Lumen.Solve Fingerprint

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Mask;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class LumenHashSolver extends GhidraScript {

    /** Entry address -> the fingerprint IDA computed. From ida-fingerprints.json. */
    private static final Map<String, String> TARGETS = new LinkedHashMap<>();
    static {
        TARGETS.put("00465420", "183eb1a83727c93dce811742ba046d6a"); // tedting     (matches today)
        TARGETS.put("00465438", "149f43baf81f2965b75a9553255334a5"); // sub_465438  (matches today)
        TARGETS.put("00401090", "cc82aa1f46ad93b88db728b49847e58b"); // _start      (same len, differs)
        TARGETS.put("00401100", "337364cbfcd7d70820cfa07eea637119"); // reg_tm      (same len, differs)
        TARGETS.put("004010d0", "ae82eea70dbdccb92aaa826e9859fb5a"); // dereg_tm    (len differs)
        TARGETS.put("00401140", "60d161704833b98e7cc0c32465f4c0c0"); // dtors_aux   (len differs)
    }

    /** Masking policies to try. */
    private enum Policy { NONE, RELOCS_ONLY, ADDRESS_LIKE, ALL_OPERANDS }

    @Override
    protected void run() throws Exception {
        Map<String, Integer> wins = new LinkedHashMap<>();
        int found = 0;

        for (Map.Entry<String, String> t : TARGETS.entrySet()) {
            Address addr = currentProgram.getAddressFactory().getAddress(t.getKey());
            Function f = currentProgram.getFunctionManager().getFunctionAt(addr);
            if (f == null) {
                println("skip " + t.getKey() + ": no function there");
                continue;
            }
            found++;
            println("");
            println(t.getKey() + "  " + f.getName()
                + "  ghidra_len=" + f.getBody().getNumAddresses()
                + "  target=" + t.getValue());

            for (Policy p : Policy.values()) {
                for (boolean withMask : new boolean[] { true, false }) {
                    String label = p + (withMask ? "+mask" : "");
                    String got = hex(digest(f, p, withMask));
                    boolean hit = got.equals(t.getValue());
                    if (hit) {
                        wins.merge(label, 1, Integer::sum);
                    }
                    println(String.format("    %-22s %s %s", label, got, hit ? "<== MATCH" : ""));
                }
            }
        }

        println("");
        println("functions found: " + found + " of " + TARGETS.size());
        if (wins.isEmpty()) {
            println("no variant matched any target");
        } else {
            println("variants that matched at least one target:");
            wins.forEach((k, v) -> println("  " + v + "x  " + k));
            println("");
            println("A variant matching ALL targets is IDA's algorithm. One matching only the");
            println("same-length targets still leaves the function-boundary question open.");
        }
    }

    /**
     * Hashes the function under one policy.
     *
     * Deliberately no import-name or string term — that is exactly what is under suspicion,
     * so none of these variants include it.
     */
    private byte[] digest(Function f, Policy policy, boolean appendMask) throws Exception {
        ByteArrayOutputStream norm = new ByteArrayOutputStream();
        ByteArrayOutputStream masks = new ByteArrayOutputStream();

        AddressSetView body = f.getBody();
        Memory mem = currentProgram.getMemory();
        CodeUnitIterator units = currentProgram.getListing().getCodeUnits(body, true);

        while (units.hasNext()) {
            CodeUnit cu = units.next();
            int len = cu.getLength();
            if (len <= 0 || len > 64) {
                continue;
            }
            byte[] raw = new byte[len];
            try {
                mem.getBytes(cu.getMinAddress(), raw);
            } catch (Exception e) {
                java.util.Arrays.fill(raw, (byte) 0);
            }
            byte[] mask = new byte[len];

            if (policy != Policy.NONE) {
                markRelocations(cu.getMinAddress(), len, mask);
                if (cu instanceof Instruction && policy != Policy.RELOCS_ONLY) {
                    markOperands((Instruction) cu, body, mask, policy);
                }
            }
            for (int i = 0; i < len; i++) {
                raw[i] &= (byte) ~mask[i];
            }
            norm.write(raw);
            masks.write(mask);
        }

        MessageDigest md = MessageDigest.getInstance("MD5");
        md.update(norm.toByteArray());
        if (appendMask) {
            md.update(masks.toByteArray());
        }
        return md.digest();
    }

    private void markOperands(Instruction insn, AddressSetView body, byte[] mask, Policy policy) {
        boolean leaves = leavesFunction(insn, body);
        for (int i = 0; i < insn.getNumOperands(); i++) {
            Mask om;
            try {
                om = insn.getPrototype().getOperandValueMask(i);
            } catch (RuntimeException e) {
                continue;
            }
            if (om == null) {
                continue;
            }
            boolean want = policy == Policy.ALL_OPERANDS || addressLike(insn, i, body, leaves);
            if (!want) {
                continue;
            }
            byte[] bits = om.getBytes();
            for (int b = 0; b < Math.min(bits.length, mask.length); b++) {
                if (bits[b] != 0) {
                    mask[b] = (byte) 0xFF;
                }
            }
        }
    }

    private boolean addressLike(Instruction insn, int op, AddressSetView body, boolean leaves) {
        if (leaves) {
            for (Object o : insn.getOpObjects(op)) {
                if (o instanceof Address || o instanceof ghidra.program.model.scalar.Scalar) {
                    return true;
                }
            }
        }
        for (Object o : insn.getOpObjects(op)) {
            if (o instanceof Address) {
                return !body.contains((Address) o);
            }
        }
        for (Reference r : insn.getOperandReferences(op)) {
            RefType rt = r.getReferenceType();
            if (rt.isData() || rt.isIndirect()) {
                return true;
            }
            if (rt.isFlow() && !body.contains(r.getToAddress())) {
                return true;
            }
        }
        return false;
    }

    private boolean leavesFunction(Instruction insn, AddressSetView body) {
        FlowType ft = insn.getFlowType();
        if ((!ft.isCall() && !ft.isJump()) || ft.isComputed()) {
            return false;
        }
        Address[] flows = insn.getFlows();
        if (flows == null || flows.length == 0) {
            return ft.isCall();
        }
        for (Address a : flows) {
            if (!body.contains(a)) {
                return true;
            }
        }
        return false;
    }

    private void markRelocations(Address start, int len, byte[] mask) {
        var table = currentProgram.getRelocationTable();
        if (table == null) {
            return;
        }
        for (int i = 0; i < len; i++) {
            List<Relocation> here;
            try {
                here = table.getRelocations(start.add(i));
            } catch (Exception e) {
                return;
            }
            if (here == null || here.isEmpty()) {
                continue;
            }
            int width = 1;
            for (Relocation r : here) {
                width = Math.max(width, Math.max(1, r.getLength()));
            }
            for (int j = i; j < Math.min(len, i + width); j++) {
                mask[j] = (byte) 0xFF;
            }
        }
    }

    private static String hex(byte[] b) {
        return java.util.HexFormat.of().formatHex(b);
    }
}
