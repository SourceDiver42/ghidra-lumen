package lumen;

import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.listing.Program;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Computes a reproducible MD5 fingerprint of a function's byte content.
 *
 * Note: This is not identical to IDA Pro's Lumina fingerprint algorithm.
 * It enables Ghidra-to-Ghidra sharing via Lumen. Cross-compatibility with
 * IDA Pro data would require reverse-engineering IDA's normalization scheme.
 */
class FunctionHasher {

    static byte[] computeHash(Function function, Program program) {
        try {
            Memory memory = program.getMemory();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();

            for (AddressRange range : function.getBody()) {
                int len = (int) Math.min(range.getLength(), Integer.MAX_VALUE);
                byte[] chunk = new byte[len];
                try {
                    memory.getBytes(range.getMinAddress(), chunk);
                } catch (MemoryAccessException e) {
                    Arrays.fill(chunk, (byte) 0x00);
                }
                baos.write(chunk);
            }

            MessageDigest md = MessageDigest.getInstance("MD5");
            return md.digest(baos.toByteArray());
        } catch (Exception e) {
            // Fallback: derive a hash from the entry point string so it's still unique
            try {
                MessageDigest md = MessageDigest.getInstance("MD5");
                md.update(function.getEntryPoint().toString().getBytes());
                return md.digest();
            } catch (Exception ex) {
                return new byte[16];
            }
        }
    }
}
