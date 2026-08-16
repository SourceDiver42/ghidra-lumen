package lumen.hash;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

/**
 * Computes the 16-byte fingerprint a Lumina server keys functions on.
 *
 * This is an interface because there is more than one answer. The fingerprint decides
 * which local function a server record refers to, so an implementation that matches IDA's
 * is a prerequisite for consuming IDA-authored data, while a simpler one is perfectly
 * adequate for sharing between Ghidra sessions. See {@link RawBytesMd5Hasher} for what is
 * in use today and why it does not interoperate with IDA.
 */
public interface FunctionHasher {

    /** The fingerprint length the protocol expects. */
    int HASH_LENGTH = 16;

    /**
     * @return a 16-byte fingerprint, never null; implementations degrade to a
     *         deterministic value rather than failing, since one unreadable function
     *         should not abort a whole pull
     */
    byte[] hash(Function function, Program program);

    /** Short identifier for logging and settings, e.g. {@code "raw-md5"}. */
    String getId();

    /** Whether fingerprints from this hasher are expected to match IDA's. */
    boolean isIdaCompatible();
}
