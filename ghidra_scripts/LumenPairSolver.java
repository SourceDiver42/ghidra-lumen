/* ###
 * Diagnoses specific functions whose IDA fingerprint is known.
 *
 * The global oracle in LumenMaskSolver can only find failures where a single wrong decision
 * separates us from IDA, because it has to search blindly against a set of thousands. Once a
 * function is paired with its IDA answer, the search becomes targeted and can go several
 * decisions deep -- which is where the remaining rules are, since a hundred-instruction
 * function usually gets more than one operand wrong at a time.
 *
 * Pairs come from length uniqueness: among functions that do not match, a length held by
 * exactly one function on each side identifies the pair. The server cannot help here --
 * IDA pushes an empty name for every auto-named function, so nothing it stores carries an
 * address.
 *
 * Input lines: <ghidra-entry-hex> <len> <our-hash> <ida-hash>
 *
 * Headless:
 *   analyzeHeadless <proj> <name> -process <binary> -noanalysis \
 *       -scriptPath <repo>/ghidra_scripts -postScript LumenPairSolver.java pairs.txt
 */
//@category Lumen
//@menupath Tools.Lumen.Solve Paired Functions

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Mask;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class LumenPairSolver extends GhidraScript {

    /** How many simultaneous wrong decisions to search for. */
    private static final int MAX_FLIPS = 3;
    /** Beyond this many maskable operands the subset search is too wide to be useful. */
    private static final int MAX_CANDS = 40;

    private static final class Cand {
        Instruction insn;
        int op;
        int spanOffset;
        boolean weMask;
        String kind() {
            StringBuilder sb = new StringBuilder(insn.getMnemonicString() + " op" + op + " [");
            for (Object o : insn.getOpObjects(op)) {
                sb.append(o.getClass().getSimpleName()).append(' ');
            }
            sb.append("] ");
            Reference[] rs = insn.getOperandReferences(op);
            if (rs.length == 0) {
                sb.append("noref");
            }
            for (Reference r : rs) {
                sb.append(r.getReferenceType());
                Address to = r.getToAddress();
                if (to != null && to.isStackAddress()) sb.append("(stack)");
                sb.append(' ');
            }
            return sb.toString().trim();
        }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            printerr("usage: LumenPairSolver <pairs.txt>");
            return;
        }

        int solved = 0, tooWide = 0, unsolved = 0, missing = 0;
        Map<String, Integer> overMask = new LinkedHashMap<>();
        Map<String, Integer> underMask = new LinkedHashMap<>();
        Map<String, Integer> depth = new LinkedHashMap<>();

        for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8)) {
            String[] p = line.trim().split("\\s+");
            if (p.length < 4) {
                continue;
            }
            Address entry = currentProgram.getAddressFactory().getAddress(p[0]);
            String target = p[3].toLowerCase();
            Function f = (entry == null) ? null
                : currentProgram.getFunctionManager().getFunctionAt(entry);
            if (f == null) {
                missing++;
                continue;
            }

            List<Cand> cands = new ArrayList<>();
            byte[] span = collect(f, cands);
            if (span == null) {
                missing++;
                continue;
            }
            if (cands.size() > MAX_CANDS) {
                tooWide++;
                continue;
            }

            List<Integer> hit = search(span, cands, target);
            if (hit == null) {
                unsolved++;
                continue;
            }
            solved++;
            tally(depth, hit.size() + " flip(s)");
            for (int i : hit) {
                Cand c = cands.get(i);
                tally(c.weMask ? overMask : underMask, c.kind());
            }
        }

        println("");
        println("pairs solved      : " + solved);
        println("  unsolved        : " + unsolved);
        println("  too many operands: " + tooWide);
        println("  function missing : " + missing);
        report("Flips needed per solved function", depth);
        report("WE MASK, IDA KEEPS (over-mask)", overMask);
        report("IDA MASKS, WE KEEP (under-mask)", underMask);
    }

    /** Searches flip-subsets of increasing size for one reproducing the target. */
    private List<Integer> search(byte[] span, List<Cand> cands, String target) {
        int n = cands.size();
        List<Integer> none = new ArrayList<>();
        if (hash(span, cands, none).equals(target)) {
            return none;
        }
        for (int size = 1; size <= MAX_FLIPS; size++) {
            int[] idx = new int[size];
            List<Integer> found = combine(span, cands, target, idx, 0, 0, n);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    private List<Integer> combine(byte[] span, List<Cand> cands, String target,
                                  int[] idx, int depth, int start, int n) {
        if (depth == idx.length) {
            List<Integer> sel = new ArrayList<>();
            for (int i : idx) {
                sel.add(i);
            }
            return hash(span, cands, sel).equals(target) ? sel : null;
        }
        for (int i = start; i < n; i++) {
            idx[depth] = i;
            List<Integer> r = combine(span, cands, target, idx, depth + 1, i + 1, n);
            if (r != null) {
                return r;
            }
        }
        return null;
    }

    private String hash(byte[] span, List<Cand> cands, List<Integer> flip) {
        byte[] mask = new byte[span.length];
        for (int i = 0; i < cands.size(); i++) {
            Cand c = cands.get(i);
            boolean doMask = flip.contains(i) ? !c.weMask : c.weMask;
            if (!doMask) {
                continue;
            }
            Mask m;
            try {
                m = c.insn.getPrototype().getOperandValueMask(c.op);
            } catch (RuntimeException e) {
                continue;
            }
            byte[] bits = m.getBytes();
            for (int b = 0; b < bits.length; b++) {
                int at = c.spanOffset + b;
                if (at < mask.length && bits[b] != 0) {
                    mask[at] = (byte) 0xFF;
                }
            }
        }
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] norm = new byte[span.length];
            for (int i = 0; i < span.length; i++) {
                norm[i] = (byte) (span[i] & ~mask[i]);
            }
            md.update(norm);
            md.update(mask);
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private byte[] collect(Function f, List<Cand> cands) {
        AddressSetView body = f.getBody();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Address cursor = f.getEntryPoint();
        Address last = body.getMaxAddress();
        if (last == null) {
            return null;
        }
        while (cursor != null && cursor.compareTo(last) <= 0) {
            CodeUnit cu = currentProgram.getListing().getCodeUnitContaining(cursor);
            int len = (cu != null) ? cu.getLength() : 1;
            Address cuStart = (cu != null) ? cu.getMinAddress() : cursor;
            int skip = (int) cursor.subtract(cuStart);
            if (skip > 0) {
                len -= skip;
            }
            if (len <= 0 || len > 64) {
                len = 1;
                cu = null;
            }
            long remaining = last.subtract(cursor) + 1;
            if (len > remaining) {
                len = (int) remaining;
            }
            byte[] raw = new byte[len];
            try {
                currentProgram.getMemory().getBytes(cursor, raw);
            } catch (Exception e) {
                java.util.Arrays.fill(raw, (byte) 0);
            }
            if (cu instanceof Instruction && skip == 0) {
                Instruction insn = (Instruction) cu;
                boolean leaves = leavesFunction(insn, body);
                for (int i = 0; i < insn.getNumOperands(); i++) {
                    Mask m;
                    try {
                        m = insn.getPrototype().getOperandValueMask(i);
                    } catch (RuntimeException e) {
                        continue;
                    }
                    if (m == null) {
                        continue;
                    }
                    Cand c = new Cand();
                    c.insn = insn;
                    c.op = i;
                    c.spanOffset = out.size();
                    c.weMask = shouldMask(insn, i, body, leaves);
                    cands.add(c);
                }
            }
            out.write(raw, 0, len);
            try {
                cursor = cursor.add(len);
            } catch (Exception e) {
                break;
            }
        }
        return out.toByteArray();
    }

    // Mirrors NormalizedMd5Hasher.shouldMaskOperand.
    private boolean shouldMask(Instruction insn, int op, AddressSetView body, boolean leaves) {
        boolean encodes = false;
        for (Object o : insn.getOpObjects(op)) {
            if (o instanceof Address || o instanceof Scalar) {
                encodes = true;
            }
        }
        if (!encodes) {
            return false;
        }
        if (leaves && isFlowOperand(insn, op)) {
            return true;
        }
        for (Object o : insn.getOpObjects(op)) {
            if (o instanceof Address) {
                return !body.contains((Address) o);
            }
        }
        for (Reference r : insn.getOperandReferences(op)) {
            Address to = r.getToAddress();
            if (to == null || to.isStackAddress() || to.isRegisterAddress()) {
                continue;
            }
            boolean encoded = false;
            for (Object o : insn.getOpObjects(op)) {
                if (o instanceof Address
                        || (o instanceof Scalar
                            && ((Scalar) o).getUnsignedValue() == to.getOffset())) {
                    encoded = true;
                }
            }
            if (!encoded) {
                continue;
            }
            RefType t = r.getReferenceType();
            if (t.isData() || t.isIndirect()) {
                return true;
            }
            if (t.isFlow() && !body.contains(to)) {
                return true;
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
            try {
                if (currentProgram.getMemory().contains(insn.getMinAddress().getNewAddress(v))) {
                    return true;
                }
            } catch (Exception ignored) {
                // not an address here
            }
        }
        return false;
    }

    private boolean isFlowOperand(Instruction insn, int op) {
        for (Object o : insn.getOpObjects(op)) {
            if (o instanceof Address || o instanceof Scalar) {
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

    private static void tally(Map<String, Integer> m, String k) {
        m.merge(k, 1, Integer::sum);
    }

    private void report(String title, Map<String, Integer> m) {
        if (m.isEmpty()) {
            return;
        }
        println("");
        println(title + ":");
        m.entrySet().stream()
            .sorted((a, b) -> b.getValue() - a.getValue())
            .limit(20)
            .forEach(e -> println("  " + e.getValue() + "x  " + e.getKey()));
    }
}
