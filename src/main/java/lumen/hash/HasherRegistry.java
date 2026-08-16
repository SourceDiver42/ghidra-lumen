package lumen.hash;

import ghidra.program.model.listing.Program;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Chooses the {@link FunctionHasher} to use for a program.
 *
 * <p>The fingerprint is what a server keys records on, so everyone sharing a server has to
 * agree on it. The protocol has no field describing which flavour a record used — it only
 * distinguishes "MD5" from "unknown" — so a disagreement is invisible: both sides simply
 * find nothing. Choosing a hasher is therefore a decision about which pool of data you are
 * joining, not a tuning knob.
 *
 * <p>The default is {@link NormalizedMd5Hasher} because it demonstrably reproduces IDA's
 * fingerprints, which is the whole point of speaking this protocol. {@link RawBytesMd5Hasher}
 * remains available for anyone who pushed data with it before that was established.
 */
public final class HasherRegistry {

    private static final Map<String, FunctionHasher> BY_ID = new LinkedHashMap<>();

    /**
     * The normalised hasher, because it reproduces IDA's Lumina fingerprint.
     *
     * Verified against IDA 9.1: for functions where both tools agree on the byte range, the
     * fingerprint IDA pushed to a Lumina server and the one {@link NormalizedMd5Hasher}
     * computes in Ghidra are identical. Since lookup <i>is</i> the hash, this is what makes
     * IDA-authored metadata findable at all — {@link RawBytesMd5Hasher} can only ever match
     * another Ghidra user who also chose it.
     */
    private static final FunctionHasher DEFAULT = new NormalizedMd5Hasher();

    static {
        register(DEFAULT);
        register(new RawBytesMd5Hasher());
    }

    private HasherRegistry() {}

    public static void register(FunctionHasher hasher) {
        BY_ID.put(hasher.getId(), hasher);
    }

    /**
     * The hasher to use for a program when the user has expressed no preference.
     *
     * When an IDA-compatible hasher exists it will be selected here by
     * {@code program.getLanguage().getProcessor()}, since the byte-masking rules are
     * per-architecture.
     */
    public static FunctionHasher forProgram(Program program) {
        return DEFAULT;
    }

    /** The id callers should treat as the default when reading settings. */
    public static String defaultId() {
        return DEFAULT.getId();
    }

    public static FunctionHasher byId(String id) {
        FunctionHasher h = BY_ID.get(id);
        return h != null ? h : DEFAULT;
    }

    public static Map<String, FunctionHasher> all() {
        return Collections.unmodifiableMap(BY_ID);
    }
}
