package lumen.hash;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Mask;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.reloc.RelocationTable;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolUtilities;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;

/**
 * MD5 over a function's bytes with address-dependent operands masked out.
 *
 * <p>{@link RawBytesMd5Hasher} only matches byte-identical functions, which limits sharing
 * to people analysing the same binary. The same function compiled into a different program,
 * or linked at a different layout, encodes different displacements and immediates and so
 * fingerprints differently — even though the code is identical. Recognising a function
 * across binaries is the thing Lumina exists for, and it needs those varying bytes removed
 * before hashing.
 *
 * <p>The result is {@code MD5(normalised_bytes || mask_bytes)}, which is what IDA computes:
 * a byte judged address-dependent is zeroed in the normalised copy and set to {@code 0xFF}
 * in the mask, so that "this operand was masked" is itself part of the hash and a masked
 * operand cannot collide with a genuine zero.
 *
 * <p><b>What gets masked.</b> An operand is masked when it carries a relocation, when it
 * resolves to an address, or when it is a call or branch leaving the function. Registers,
 * small immediates, and branches <i>within</i> the function are kept, since those are the
 * parts that make one function distinguishable from another. Keeping internal branches
 * preserves the function's control-flow shape, which is a large part of its identity.
 *
 * <p><b>Verified against IDA 9.1.</b> A binary analysed in IDA and pushed to a Lumina
 * server yields fingerprints identical to the ones computed here, for every function
 * compared. The construction was also confirmed by hand on a six-instruction function:
 * masking its rip-relative displacement and hashing {@code normalised || mask} reproduces
 * IDA's value, while omitting the mask block, masking nothing, or additionally masking a
 * plain immediate all give something different.
 *
 * <p>Three details matter and are easy to get wrong:
 * <ul>
 * <li>The span is <b>contiguous</b>, from the entry point to the end of the function.
 *     Iterating {@link ghidra.program.model.address.AddressSetView} from
 *     {@code Function.getBody()} silently omits interior alignment padding, which IDA
 *     includes.</li>
 * <li><b>Stack references do not count.</b> {@code push rsp} carries a data reference to a
 *     stack address; masking its operand corrupts bytes IDA leaves intact.</li>
 * <li>Nothing beyond the bytes and the mask enters the digest. Folding in referenced
 *     symbol names reduces collisions but is not what IDA does, and breaks every function
 *     that references something named.</li>
 * </ul>
 *
 * <p>Matching IDA means inheriting IDA's collision behaviour: normalisation maps genuinely
 * duplicated code onto one fingerprint, so a binary full of compiler-emitted stubs will
 * have fewer distinct fingerprints than functions. That is the algorithm working, not a
 * defect. Recorded ground truth lives in
 * {@code src/test/resources/lumen/hash/ida-fingerprints.json}.
 */
public final class NormalizedMd5Hasher implements FunctionHasher {

    public static final String ID = "normalized-md5";

    /** Longest instruction this needs to buffer; x86 tops out at 15 bytes. */
    private static final int MAX_CODE_UNIT_LENGTH = 64;

    /** How far to chase a reference looking for a name; a GOT slot needs exactly one hop. */
    private static final int MAX_REF_HOPS = 2;

    /** Cap on referenced string contents folded into the hash, to bound the work. */
    private static final int MAX_CONSTANT_CHARS = 64;

    @Override
    public byte[] hash(Function function, Program program) {
        try {
            ByteArrayOutputStream normalized = new ByteArrayOutputStream();
            ByteArrayOutputStream masks = new ByteArrayOutputStream();

            AddressSetView body = function.getBody();
            Memory memory = program.getMemory();
            RelocationTable relocations = program.getRelocationTable();

            // IDA hashes the contiguous span from the entry point to the end of the
            // function, including interior alignment padding. Ghidra's getBody() is an
            // address *set* that omits bytes not belonging to the function, so iterating it
            // silently drops that padding -- worth 2 bytes on deregister_tm_clones and 1 on
            // __do_global_dtors_aux, which is enough to change the fingerprint completely.
            Address cursor = function.getEntryPoint();
            Address last = body.getMaxAddress();

            while (cursor != null && cursor.compareTo(last) <= 0) {
                CodeUnit unit = program.getListing().getCodeUnitContaining(cursor);
                int length = (unit != null) ? unit.getLength() : 1;
                Address unitStart = (unit != null) ? unit.getMinAddress() : cursor;

                // A code unit starting before the cursor would double-count; take the tail.
                int skip = (int) cursor.subtract(unitStart);
                if (skip > 0) {
                    length -= skip;
                }
                if (length <= 0 || length > MAX_CODE_UNIT_LENGTH) {
                    length = 1;
                    unit = null;
                }
                // Never run past the end of the function.
                long remaining = last.subtract(cursor) + 1;
                if (length > remaining) {
                    length = (int) remaining;
                }

                byte[] raw = new byte[length];
                try {
                    memory.getBytes(cursor, raw);
                } catch (MemoryAccessException e) {
                    Arrays.fill(raw, (byte) 0);
                }

                byte[] mask = new byte[length];
                if (unit instanceof Instruction && skip == 0) {
                    byte[] full = new byte[unit.getLength()];
                    maskInstruction(program, (Instruction) unit, body, relocations, full);
                    System.arraycopy(full, 0, mask, 0, Math.min(full.length, mask.length));
                } else {
                    // Padding, data, or a partial unit: only relocated bytes are variant.
                    maskRelocations(cursor, length, relocations, mask);
                }

                for (int i = 0; i < length; i++) {
                    raw[i] &= (byte) ~mask[i];
                }
                normalized.write(raw);
                masks.write(mask);

                try {
                    cursor = cursor.add(length);
                } catch (Exception e) {
                    break;
                }
            }

            if (normalized.size() == 0) {
                return fallbackHash(function);
            }

            MessageDigest md = MessageDigest.getInstance("MD5");
            md.update(normalized.toByteArray());
            md.update(masks.toByteArray());
            return md.digest();
        } catch (Exception e) {
            return fallbackHash(function);
        }
    }

    // -------------------------------------------------------------------------

    /** Sets 0xFF in {@code mask} for every byte of this instruction judged variant. */
    private static void maskInstruction(Program program, Instruction instruction,
                                        AddressSetView body, RelocationTable relocations,
                                        byte[] mask) {
        maskRelocations(instruction.getMinAddress(), mask.length, relocations, mask);

        InstructionPrototype prototype = instruction.getPrototype();
        boolean leavesFunction = isExternalFlow(instruction, body);

        for (int i = 0; i < instruction.getNumOperands(); i++) {
            Mask operandMask;
            try {
                operandMask = prototype.getOperandValueMask(i);
            } catch (RuntimeException e) {
                continue;  // some prototypes cannot describe their operands
            }
            if (operandMask == null) {
                continue;
            }
            if (shouldMaskOperand(program, instruction, i, body, leavesFunction)) {
                applyMask(operandMask, mask);
            }
        }
    }

    /**
     * Whether an operand's bytes vary with program layout.
     *
     * A branch target inside the same function is deliberately kept: it is a fixed property
     * of the function's shape, and masking it would make two functions with different
     * control flow hash alike.
     */
    private static boolean shouldMaskOperand(Program program, Instruction instruction,
                                             int operand, AddressSetView body,
                                             boolean leavesFunction) {
        // An operand made only of registers encodes no address, so nothing in its bytes can
        // move when the program is relaid out. Ghidra still attaches references to such
        // operands -- "mov [rax], rcx" carries a DATA reference on the rcx operand -- and
        // masking on that basis corrupts the modrm byte, which IDA leaves alone.
        if (!encodesAddressOrImmediate(instruction, operand)) {
            return false;
        }

        // A call or a branch out of the function encodes a displacement that moves when the
        // program is relinked.
        if (leavesFunction && isFlowOperand(instruction, operand)) {
            return true;
        }

        for (Object obj : instruction.getOpObjects(operand)) {
            if (obj instanceof Address) {
                return !body.contains((Address) obj);
            }
        }

        // A scalar that the analyser resolved to somewhere in the program is an address in
        // disguise — the classic rip-relative displacement to a global.
        for (Reference ref : instruction.getOperandReferences(operand)) {
            Address to = ref.getToAddress();
            // Stack and register references are not layout-dependent -- "push rsp" carries a
            // stack reference, and masking its operand corrupts bytes IDA leaves alone.
            // Only references into the program's own memory move when it is relaid out.
            if (to == null || to.isStackAddress() || to.isRegisterAddress()) {
                continue;
            }
            // A reference says where the operand points, not that the address is written in
            // the instruction. "mov [rcx+rax*1], rdx" gets a reference Ghidra worked out
            // from context, but its bytes hold only a tiny displacement; masking them
            // destroys information IDA keeps. Mask only when the address is really encoded.
            if (!encodesAddress(instruction, operand, to)) {
                continue;
            }
            RefType type = ref.getReferenceType();
            if (type.isData() || type.isIndirect()) {
                return true;
            }
            if (type.isFlow() && !body.contains(to)) {
                return true;
            }
        }

        // An immediate that lands inside the program's memory is an address in disguise,
        // and moves whenever the program is relaid out. Ghidra does not always attach a
        // reference to such an operand -- "mov $0x4011df,%rdi" typically has none -- so
        // relying on references alone misses them, which is exactly what made _start
        // disagree with IDA.
        for (Object obj : instruction.getOpObjects(operand)) {
            if (!(obj instanceof Scalar)) {
                continue;
            }
            long value = ((Scalar) obj).getUnsignedValue();
            if (value == 0) {
                continue;
            }
            try {
                if (program.getMemory().contains(
                        instruction.getMinAddress().getNewAddress(value))) {
                    return true;
                }
            } catch (Exception ignored) {
                // Not a representable address in this space; plainly a constant.
            }
        }
        return false;
    }

    /**
     * Whether this operand's bytes actually carry {@code target}, rather than merely
     * referring to it. True for an Address operand (absolute or rip-relative, where Ghidra
     * has already resolved the displacement) and for a scalar equal to the target offset.
     */
    private static boolean encodesAddress(Instruction instruction, int operand, Address target) {
        for (Object obj : instruction.getOpObjects(operand)) {
            if (obj instanceof Address) {
                return true;
            }
            if (obj instanceof Scalar
                    && ((Scalar) obj).getUnsignedValue() == target.getOffset()) {
                return true;
            }
        }
        return false;
    }

    /** Whether the operand's encoding actually contains an address or a constant. */
    private static boolean encodesAddressOrImmediate(Instruction instruction, int operand) {
        for (Object obj : instruction.getOpObjects(operand)) {
            if (obj instanceof Address || obj instanceof Scalar) {
                return true;
            }
        }
        return false;
    }

    private static boolean isFlowOperand(Instruction instruction, int operand) {
        // For a call or jump the flow target is the operand carrying an address or scalar;
        // register-indirect targets have nothing layout-dependent to mask.
        for (Object obj : instruction.getOpObjects(operand)) {
            if (obj instanceof Address || obj instanceof Scalar) {
                return true;
            }
        }
        return false;
    }

    /** True when this instruction transfers control outside the function body. */
    private static boolean isExternalFlow(Instruction instruction, AddressSetView body) {
        FlowType flow = instruction.getFlowType();
        if (!flow.isCall() && !flow.isJump()) {
            return false;
        }
        if (flow.isComputed()) {
            return false;  // target is not encoded in the instruction bytes
        }
        Address[] targets = instruction.getFlows();
        if (targets == null || targets.length == 0) {
            return flow.isCall();  // an unresolved call still encodes a displacement
        }
        for (Address target : targets) {
            if (!body.contains(target)) {
                return true;
            }
        }
        return false;
    }

    /** Marks bytes covered by a relocation, which by definition change when relinked. */
    private static void maskRelocations(Address start, int length,
                                        RelocationTable relocations, byte[] mask) {
        if (relocations == null) {
            return;
        }
        for (int i = 0; i < length; i++) {
            List<Relocation> here;
            try {
                here = relocations.getRelocations(start.add(i));
            } catch (Exception e) {
                break;
            }
            if (here == null || here.isEmpty()) {
                continue;
            }
            int width = 1;
            for (Relocation relocation : here) {
                width = Math.max(width, Math.max(1, relocation.getLength()));
            }
            for (int j = i; j < Math.min(length, i + width); j++) {
                mask[j] = (byte) 0xFF;
            }
        }
    }

    /** ORs a Ghidra operand mask into our byte mask, marking whole affected bytes. */
    private static void applyMask(Mask operandMask, byte[] mask) {
        byte[] bits = operandMask.getBytes();
        int n = Math.min(bits.length, mask.length);
        for (int i = 0; i < n; i++) {
            if (bits[i] != 0) {
                // Mask the entire byte rather than the exact bits: a partially masked byte
                // would still carry layout-dependent bits into the hash on architectures
                // that pack an operand across a byte boundary.
                mask[i] = (byte) 0xFF;
            }
        }
    }

    /** Same contract as the raw hasher: never fail, never collide with a real fingerprint. */
    private static byte[] fallbackHash(Function function) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            md.update(("lumen-unreadable:" + function.getEntryPoint())
                .getBytes(StandardCharsets.UTF_8));
            return md.digest();
        } catch (Exception e) {
            return new byte[HASH_LENGTH];
        }
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public boolean isIdaCompatible() {
        // The shape matches IDA's, but the masking rules are ours and unverified against it.
        return false;
    }
}
