package lumen.ida;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The decoded contents of a Lumina {@code func_data} blob — everything IDA knows about a
 * function beyond its name.
 *
 * Fields are null or empty when the corresponding chunk was absent. A blob almost never
 * carries all of them; IDA writes only what the user actually set.
 *
 * @see MetadataParser
 */
public final class FuncMetadata {

    /** Metadata chunk keys ({@code MDK_*} in IDA). */
    public static final int MD_TYPE_INFO     = 0x01;
    public static final int MD_VD_ELAPSED    = 0x02;
    public static final int MD_FUNC_CMT      = 0x03;
    public static final int MD_FUNC_REPCMT   = 0x04;
    public static final int MD_INSN_CMT      = 0x05;
    public static final int MD_INSN_REPCMT   = 0x06;
    public static final int MD_EXTRA_CMT     = 0x07;
    public static final int MD_USER_STKPNTS  = 0x08;
    public static final int MD_FRAME_DESC    = 0x09;
    public static final int MD_INSN_OPREPRS  = 0x0A;

    // --- MD_TYPE_INFO ---------------------------------------------------------

    /** True when IDA guessed the prototype rather than the user declaring it. */
    public boolean typeIsAuto;
    /** The function prototype. Always {@code BT_FUNC} when present. */
    public TInfo prototype;
    /**
     * Parameter names, in declaration order — IDA's "fields string". May be shorter than
     * the parameter list, and entries may be empty for unnamed parameters.
     */
    public List<String> parameterNames = new ArrayList<>();

    // --- Comments -------------------------------------------------------------

    /** MD_FUNC_CMT — IDA's function comment. */
    public String funcComment;
    /** MD_FUNC_REPCMT — IDA's repeatable function comment. */
    public String funcRepeatableComment;

    public List<InsnComment> insnComments = new ArrayList<>();
    public List<InsnComment> insnRepeatableComments = new ArrayList<>();
    public List<ExtraComment> extraComments = new ArrayList<>();

    // --- Other ----------------------------------------------------------------

    public List<StackPoint> stackPoints = new ArrayList<>();
    public FrameDesc frame;
    public List<OperandRepr> operandReprs = new ArrayList<>();
    /** MD_VD_ELAPSED. Purpose unknown; preserved so a re-push can round-trip it. */
    public Long vdElapsed;

    /**
     * Chunks with an unrecognised key, kept verbatim.
     * Preserving them means a pull-then-push cycle does not silently discard data written
     * by a newer IDA than this parser knows about.
     */
    public Map<Integer, byte[]> unknownChunks = new LinkedHashMap<>();

    /**
     * Per-chunk parse failures. A malformed chunk is recorded here and skipped rather than
     * failing the whole blob, so one bad comment list cannot cost you the prototype.
     */
    public List<String> warnings = new ArrayList<>();

    public boolean hasAnything() {
        return prototype != null || funcComment != null || funcRepeatableComment != null
            || !insnComments.isEmpty() || !insnRepeatableComments.isEmpty()
            || !extraComments.isEmpty() || frame != null || !stackPoints.isEmpty();
    }

    // -------------------------------------------------------------------------

    /**
     * An annotation attached to an instruction, located by byte offset from the function's
     * entry point.
     *
     * <p><b>Caveat.</b> IDA's underlying location type is {@code insn_site_t}, a
     * <i>(chunk number, offset)</i> pair, but the serialized delta list collapses to a
     * single number and no open-source implementation has established how the chunk index
     * is recovered. For a single-chunk function — the overwhelming majority — the value is
     * a plain offset from the entry point. For a function with tail chunks it may not be,
     * so consumers must range-check the resulting address against the function body rather
     * than trusting it.
     */
    public abstract static class Located {
        public long offset;
    }

    public static final class InsnComment extends Located {
        public String text;

        @Override
        public String toString() { return "+" + offset + ": " + text; }
    }

    /** Anterior and posterior comment blocks, IDA's "extra" lines around an instruction. */
    public static final class ExtraComment extends Located {
        public String anterior;
        public String posterior;
    }

    /** A user-defined stack pointer delta at an instruction. */
    public static final class StackPoint extends Located {
        public long spDelta;
    }

    /** Operand display formatting. Ghidra has no direct equivalent. */
    public static final class OperandRepr extends Located {
        public int flags;
        public RefInfo operand1;
        public RefInfo operand2;
    }

    /** IDA's {@code refinfo_t} — how an operand references an address. */
    public static final class RefInfo {
        public long target;
        public long base;
        public long tdelta;
        public long flags;
    }

    // -------------------------------------------------------------------------

    /** IDA's stack frame layout, {@code MD_FRAME_DESC}. */
    public static final class FrameDesc {
        /** Size of the local variable area in bytes. */
        public long localSize;
        /** Bytes of arguments purged by the callee. */
        public long argSize;
        /** Size of the saved-registers area between locals and the return address. */
        public int savedRegsSize;
        public List<FrameVar> vars = new ArrayList<>();
    }

    /** One variable on the stack frame. Every field is optional on the wire. */
    public static final class FrameVar {
        public String name;
        public TInfo type;
        /** Names belonging to {@link #type}, if it is a composite. */
        public List<String> typeFieldNames = new ArrayList<>();
        public String comment;
        public String repeatableComment;
        /** Offset within IDA's frame. Needs converting before use as a Ghidra offset. */
        public long offset;
        public boolean hasOffset;
        public long sizeBytes;
        public boolean hasSize;
        public RefInfo repr;

        @Override
        public String toString() {
            return (name != null ? name : "<unnamed>") + "@" + offset
                + (hasSize ? " (" + sizeBytes + " bytes)" : "");
        }
    }
}
