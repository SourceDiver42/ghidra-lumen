/* ###
 * For every function whose fingerprint disagrees with IDA, works out which operand
 * decisions would have to flip to agree, and aggregates the answers.
 *
 * Chasing these one at a time is slow and biased toward whatever function you happened to
 * open. This uses the set of IDA fingerprints as an oracle instead: flip the mask decision
 * on one operand (then two), rehash, and see whether the result appears anywhere in IDA's
 * set. A hit identifies both the function and the operand we got wrong, without needing to
 * pair functions up first. Aggregated over every failure, the pattern in what needs
 * flipping is the missing rule.
 *
 * Headless:
 *   analyzeHeadless <proj> <name> -process <binary> \
 *       -scriptPath <repo>/ghidra_scripts -postScript LumenMaskSolver.java <ida-hashes.txt>
 *
 * where ida-hashes.txt holds one 32-char hex fingerprint per line.
 */
//@category Lumen
//@menupath Tools.Lumen.Solve Mask Differences

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Mask;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.reloc.Relocation;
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
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class LumenMaskSolver extends GhidraScript {

    /** One maskable operand within a function, and what we decided about it. */
    private static final class Cand {
        Instruction insn;
        int op;
        int spanOffset;      // where this instruction starts within the hashed span
        boolean weMask;
        String describe() {
            StringBuilder sb = new StringBuilder(insn.getMnemonicString() + " op" + op + " [");
            for (Object o : insn.getOpObjects(op)) {
                sb.append(o.getClass().getSimpleName()).append(' ');
            }
            sb.append("] refs=");
            Reference[] rs = insn.getOperandReferences(op);
            if (rs.length == 0) {
                sb.append("none");
            }
            for (Reference r : rs) {
                sb.append(r.getReferenceType());
                Address to = r.getToAddress();
                if (to != null && to.isStackAddress()) sb.append("(stack)");
                sb.append(' ');
            }
            return sb.toString();
        }
    }

    private Set<String> idaHashes;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            printerr("usage: LumenMaskSolver <ida-hashes.txt>");
            return;
        }
        idaHashes = new HashSet<>();
        for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8)) {
            String h = line.trim().toLowerCase();
            if (h.matches("[0-9a-f]{32}")) {
                idaHashes.add(h);
            }
        }
        boolean twoFlips = false;
        for (String a : args) {
            twoFlips |= "--two".equals(a);
        }
        println("IDA fingerprints loaded: " + idaHashes.size()
            + (twoFlips ? "  (two-flip search enabled)" : ""));

        int total = 0, already = 0, solved1 = 0, solved2 = 0, unsolved = 0, solvedSpan = 0;
        Map<String, Integer> spanDeltas = new LinkedHashMap<>();
        Map<String, Integer> flipToMask = new LinkedHashMap<>();
        Map<String, Integer> flipToKeep = new LinkedHashMap<>();

        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.isThunk() || f.isExternal()) {
                continue;
            }
            total++;
            List<Cand> cands = new ArrayList<>();
            byte[] span = collect(f, cands);
            if (span == null) {
                continue;
            }
            if (idaHashes.contains(hash(span, cands, Set.of()))) {
                already++;
                continue;
            }

            // One flip.
            Integer hit = null;
            for (int i = 0; i < cands.size() && hit == null; i++) {
                if (idaHashes.contains(hash(span, cands, Set.of(i)))) {
                    hit = i;
                }
            }
            if (hit != null) {
                solved1++;
                Cand c = cands.get(hit);
                tally(c.weMask ? flipToKeep : flipToMask, c.describe());
                continue;
            }

            // Two flips. Off unless asked for: it is quadratic in operand count, and on the
            // sample it explained nothing that one flip did not.
            boolean done = false;
            if (twoFlips && cands.size() <= 60) {
                for (int i = 0; i < cands.size() && !done; i++) {
                    for (int j = i + 1; j < cands.size() && !done; j++) {
                        if (idaHashes.contains(hash(span, cands, Set.of(i, j)))) {
                            solved2++;
                            done = true;
                            for (int k : new int[] { i, j }) {
                                Cand c = cands.get(k);
                                tally(c.weMask ? flipToKeep : flipToMask, c.describe());
                            }
                        }
                    }
                }
            }
            if (!done) {
                int delta = spanSearch(f);
                if (delta != Integer.MIN_VALUE) {
                    solvedSpan++;
                    tally(spanDeltas, (delta > 0 ? "+" : "") + delta + " bytes");
                    println("  span " + (delta > 0 ? "+" : "") + delta + "  " + f.getName()
                        + " @" + f.getEntryPoint() + " ghidraEnd=" + f.getBody().getMaxAddress()
                        + " len=" + f.getBody().getNumAddresses());
                } else {
                    unsolved++;
                }
            }
        }

        println("");
        println("functions            : " + total);
        println("  already matching   : " + already);
        println("  fixed by 1 flip    : " + solved1);
        println("  fixed by 2 flips   : " + solved2);
        println("  fixed by span shift: " + solvedSpan);
        println("  still unexplained  : " + unsolved);
        report("Span adjustments that reach IDA's answer", spanDeltas);

        report("WE MASK, IDA KEEPS (we over-mask)", flipToKeep);
        report("IDA MASKS, WE KEEP (we under-mask)", flipToMask);
    }

    /**
     * Tries hashing the function over a slightly different extent.
     *
     * If no combination of masking decisions reaches IDA's answer, the two tools may simply
     * disagree about where the function ends -- Ghidra stopping at the last instruction
     * where IDA runs on through alignment padding, or vice versa. Returns the byte delta
     * that works, or MIN_VALUE if none does.
     */
    private int spanSearch(Function f) {
        // Bounded: each delta re-walks the function's code units, so a huge function costs
        // far more than the answer is worth, and real boundary disputes are a few bytes of
        // alignment padding rather than kilobytes.
        if (f.getBody().getNumAddresses() > 2048) {
            return Integer.MIN_VALUE;
        }
        for (int delta = -8; delta <= 16; delta++) {
            if (delta == 0) {
                continue;
            }
            try {
                Address end = f.getBody().getMaxAddress().add(delta);
                List<Cand> cs = new ArrayList<>();
                byte[] span = collect(f, cs, end);
                if (span != null && span.length > 0 && idaHashes.contains(hash(span, cs, Set.of()))) {
                    return delta;
                }
            } catch (Exception ignored) {
                // address ran outside the space; try the next delta
            }
        }
        return Integer.MIN_VALUE;
    }

    /** Builds the hashed span and the list of maskable operands within it. */
    private byte[] collect(Function f, List<Cand> cands) {
        return collect(f, cands, null);
    }

    private byte[] collect(Function f, List<Cand> cands, Address endOverride) {
        AddressSetView body = f.getBody();
        Memory mem = currentProgram.getMemory();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Address cursor = f.getEntryPoint();
        Address last = (endOverride != null) ? endOverride : body.getMaxAddress();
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
                mem.getBytes(cursor, raw);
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

    /** Hashes the span with our decisions, flipping the candidates named in {@code flip}. */
    private String hash(byte[] span, List<Cand> cands, Set<Integer> flip) {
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
                int idx = c.spanOffset + b;
                if (idx < mask.length && bits[b] != 0) {
                    mask[idx] = (byte) 0xFF;
                }
            }
        }
        // Relocations are masked unconditionally; they are not a decision we vary.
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
                // not an address in this space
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
            .limit(25)
            .forEach(e -> println("  " + e.getValue() + "x  " + e.getKey()));
    }
}
