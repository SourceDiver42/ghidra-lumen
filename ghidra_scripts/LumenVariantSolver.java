/* ###
 * Searches structural variants of the fingerprint against known IDA answers.
 *
 * Operand-masking rules are exhausted: for functions paired with their IDA fingerprint, no
 * combination of up to three masking decisions reproduces IDA's value. Whatever is left is
 * therefore not about which operands to mask, but about how the hash is built. This tries
 * the remaining structural choices as a matrix:
 *
 *   - the extent of the span, from -32 to +32 bytes around Ghidra's function end;
 *   - mask granularity, whole bytes versus the exact bits Ghidra reports;
 *   - whether relocated bytes are masked at all;
 *   - whether the mask block is appended to the digest.
 *
 * Each is a plausible divergence and each is cheap to test, which beats reasoning about
 * them. A variant that reproduces IDA's answer across many functions is the next rule; one
 * that works for a single function is noise.
 *
 * Input lines: <ghidra-entry-hex> <len> <our-hash> <ida-hash>
 *
 * Headless:
 *   analyzeHeadless <proj> <name> -process <binary> -noanalysis \
 *       -scriptPath <repo>/ghidra_scripts -postScript LumenVariantSolver.java pairs.txt
 */
//@category Lumen
//@menupath Tools.Lumen.Solve Structural Variants

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Mask;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class LumenVariantSolver extends GhidraScript {

    /**
     * Span sweep range. Deliberately wide: Ghidra can under-bound a function by hundreds of
     * bytes when it fails to attach a tail, and a narrow sweep silently reports "no variant
     * works" for exactly those cases.
     */
    private static int spanLo = -32;
    private static int spanHi = 32;
    /** Sweep only the known-good flag combination unless asked for the full matrix. */
    private static boolean fullMatrix = false;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            printerr("usage: LumenVariantSolver <pairs.txt>");
            return;
        }
        for (String a : args) {
            if (a.startsWith("--span=")) {
                String[] r = a.substring(7).split(",");
                spanLo = Integer.parseInt(r[0]);
                spanHi = Integer.parseInt(r[1]);
            }
            fullMatrix |= "--full".equals(a);
        }
        println("span sweep " + spanLo + ".." + spanHi
            + (fullMatrix ? ", full variant matrix" : ", byteMask+relocs+maskBlock only"));
        Map<String, Integer> winners = new LinkedHashMap<>();
        int solved = 0, unsolved = 0, missing = 0;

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

            String win = null;
            for (int delta = spanLo; delta <= spanHi && win == null; delta++) {
                for (int flags = fullMatrix ? 0 : 6; flags < 8 && win == null;
                        flags += fullMatrix ? 1 : 8) {
                    boolean bitExact = (flags & 1) != 0;
                    boolean maskRelocs = (flags & 2) != 0;
                    boolean appendMask = (flags & 4) != 0;
                    String got = hash(f, delta, bitExact, maskRelocs, appendMask);
                    if (target.equals(got)) {
                        win = "span" + (delta >= 0 ? "+" : "") + delta
                            + (bitExact ? " bitExact" : " byteMask")
                            + (maskRelocs ? " relocs" : " noRelocs")
                            + (appendMask ? " +maskBlock" : " normOnly");
                    }
                }
            }
            if (win != null) {
                solved++;
                tally(winners, win);
            } else {
                unsolved++;
            }
        }

        println("");
        println("pairs solved   : " + solved);
        println("  unsolved     : " + unsolved);
        println("  missing      : " + missing);
        report("Variants that reproduce IDA", winners);
        println("");
        println("A variant winning across many functions is the missing rule.");
        println("One winning for a single function is probably coincidence.");
    }

    private String hash(Function f, int spanDelta, boolean bitExact,
                        boolean maskRelocs, boolean appendMask) {
        AddressSetView body = f.getBody();
        Address cursor = f.getEntryPoint();
        Address last;
        try {
            last = body.getMaxAddress().add(spanDelta);
        } catch (Exception e) {
            return "";
        }
        if (last == null || last.compareTo(cursor) < 0) {
            return "";
        }

        java.io.ByteArrayOutputStream norm = new java.io.ByteArrayOutputStream();
        java.io.ByteArrayOutputStream masks = new java.io.ByteArrayOutputStream();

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
            byte[] mask = new byte[len];

            if (maskRelocs) {
                markRelocs(cursor, len, mask);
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
                    if (m == null || !shouldMask(insn, i, body, leaves)) {
                        continue;
                    }
                    byte[] bits = m.getBytes();
                    for (int b = 0; b < bits.length && b < mask.length; b++) {
                        if (bits[b] == 0) {
                            continue;
                        }
                        mask[b] |= bitExact ? bits[b] : (byte) 0xFF;
                    }
                }
            }
            for (int i = 0; i < len; i++) {
                raw[i] &= (byte) ~mask[i];
            }
            norm.write(raw, 0, len);
            masks.write(mask, 0, len);
            try {
                cursor = cursor.add(len);
            } catch (Exception e) {
                break;
            }
        }

        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            md.update(norm.toByteArray());
            if (appendMask) {
                md.update(masks.toByteArray());
            }
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private void markRelocs(Address start, int len, byte[] mask) {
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
                // not an address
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
            println("");
            println("No structural variant reproduced any IDA answer.");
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
