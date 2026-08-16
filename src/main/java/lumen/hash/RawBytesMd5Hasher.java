package lumen.hash;

import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * MD5 over a function's raw bytes, in address order, with no normalisation.
 *
 * <p><b>This does not match IDA.</b> IDA's Lumina fingerprint is
 * {@code MD5(normalised_bytes || mask_bytes)}, where the mask comes from the processor
 * module's {@code calcrel} and marks the bytes that vary between builds — relocations and
 * address-valued immediates — which are zeroed in the normalised copy. Hashing raw bytes
 * instead means any function containing an absolute address fingerprints differently in
 * two binaries, so this is only useful for sharing between analyses of the <i>same</i>
 * binary, or between Ghidra users who all use this hasher.
 *
 * <p>Ghidra has the pieces needed for an IDA-compatible implementation:
 * {@code InstructionPrototype.getInstructionMask()} and {@code getOperandValueMask(int)}
 * give per-operand masks, and {@code RelocationTable} identifies relocated bytes — this is
 * exactly how Ghidra's own {@code MessageDigestFidHasher} normalises functions. The open
 * question is not mechanism but fidelity: the reference x86 reimplementation in
 * ubcctf/lumina-binja reports roughly 85% agreement with IDA, and no one has published
 * {@code calcrel} rules for other architectures.
 */
public final class RawBytesMd5Hasher implements FunctionHasher {

    public static final String ID = "raw-md5";

    @Override
    public byte[] hash(Function function, Program program) {
        try {
            Memory memory = program.getMemory();
            ByteArrayOutputStream body = new ByteArrayOutputStream();

            for (AddressRange range : function.getBody()) {
                int len = (int) Math.min(range.getLength(), Integer.MAX_VALUE);
                byte[] chunk = new byte[len];
                try {
                    memory.getBytes(range.getMinAddress(), chunk);
                } catch (MemoryAccessException e) {
                    // Unreadable memory hashes as zeros so the result stays deterministic.
                    Arrays.fill(chunk, (byte) 0x00);
                }
                body.write(chunk);
            }

            return MessageDigest.getInstance("MD5").digest(body.toByteArray());
        } catch (Exception e) {
            return fallbackHash(function);
        }
    }

    /**
     * Last resort when the body cannot be read at all: hash the entry point address.
     *
     * This is deliberately binary-specific — it will never collide with a real fingerprint,
     * so such a function simply never matches on the server rather than matching wrongly.
     */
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
        return false;
    }
}
