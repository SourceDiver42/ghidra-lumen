package lumen.ida;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import static lumen.ida.FuncMetadata.*;

/**
 * Decodes the Lumina {@code func_data} metadata blob.
 *
 * The blob is a flat sequence of length-delimited chunks:
 * <pre>
 *   { dd key ; dd size ; size bytes }*
 * </pre>
 * There is no inner total-length prefix — the {@code dd} that precedes the blob on the
 * wire is the RPC byte-buffer length, already consumed by the time we get here.
 *
 * Ported from ubcctf/lumina_structs {@code metadata.py}, cross-checked against
 * naim94a/lumen {@code common/src/md.rs}, which decodes keys 3-7 server-side.
 *
 * <p>A chunk that fails to parse is recorded in {@link FuncMetadata#warnings} and skipped;
 * the remaining chunks are still returned. Losing the prototype should not also cost you
 * the comments.
 */
public final class MetadataParser {

    private MetadataParser() {}

    public static FuncMetadata parse(byte[] blob) throws IOException {
        FuncMetadata md = new FuncMetadata();
        if (blob == null || blob.length == 0) {
            return md;
        }

        IdaReader in = new IdaReader(blob);
        while (in.hasMore()) {
            int key;
            byte[] body;
            try {
                key = in.ddInt();
                body = in.varBytes();
            } catch (IOException e) {
                // The chunk framing itself is broken; nothing after this point is reliable.
                md.warnings.add("truncated chunk header at offset " + in.position()
                    + ": " + e.getMessage());
                break;
            }
            if (body.length == 0) {
                continue;
            }
            try {
                parseChunk(md, key, body);
            } catch (IOException | RuntimeException e) {
                md.warnings.add("chunk " + key + " (" + body.length + " bytes): "
                    + e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }
        return md;
    }

    private static void parseChunk(FuncMetadata md, int key, byte[] body) throws IOException {
        IdaReader in = new IdaReader(body);
        switch (key) {
            case MD_TYPE_INFO:
                parseTypeInfo(md, in);
                break;
            case MD_VD_ELAPSED:
                md.vdElapsed = in.dq();
                break;
            case MD_FUNC_CMT:
                // Not length-prefixed and not NUL-terminated: the chunk length is the length.
                md.funcComment = in.restAsString();
                break;
            case MD_FUNC_REPCMT:
                md.funcRepeatableComment = in.restAsString();
                break;
            case MD_INSN_CMT:
                md.insnComments = readAnnotations(in, MetadataParser::readInsnComment);
                break;
            case MD_INSN_REPCMT:
                md.insnRepeatableComments = readAnnotations(in, MetadataParser::readInsnComment);
                break;
            case MD_EXTRA_CMT:
                md.extraComments = readAnnotations(in, MetadataParser::readExtraComment);
                break;
            case MD_USER_STKPNTS:
                md.stackPoints = readAnnotations(in, MetadataParser::readStackPoint);
                break;
            case MD_FRAME_DESC:
                md.frame = readFrameDesc(in);
                break;
            case MD_INSN_OPREPRS:
                md.operandReprs = readAnnotations(in, MetadataParser::readOperandRepr);
                break;
            default:
                md.unknownChunks.put(key, body);
                break;
        }
    }

    // -------------------------------------------------------------------------
    // MD_TYPE_INFO
    // -------------------------------------------------------------------------

    private static void parseTypeInfo(FuncMetadata md, IdaReader in) throws IOException {
        md.typeIsAuto = in.u8() != 0;
        md.prototype = TInfoParser.parse(in);

        // The serialized type is NUL-terminated; the "fields string" follows it.
        if (in.peekU8() == 0) {
            in.u8();
        }
        md.parameterNames = readNameList(in);

        // Attach the names to the arguments so callers get them together with the types.
        if (md.prototype != null && md.prototype.func != null) {
            List<TInfo.FuncArg> args = md.prototype.func.args;
            for (int i = 0; i < args.size() && i < md.parameterNames.size(); i++) {
                String n = md.parameterNames.get(i);
                if (n != null && !n.isEmpty()) {
                    args.get(i).name = n;
                }
            }
        }
    }

    /** Reads {@code p_string}s until the reader is exhausted. */
    private static List<String> readNameList(IdaReader in) throws IOException {
        List<String> names = new ArrayList<>();
        while (in.hasMore()) {
            int mark = in.position();
            try {
                names.add(in.pString());
            } catch (IOException e) {
                in.seek(mark);
                break;
            }
            if (in.position() == mark) {
                break;  // zero-length read would spin forever
            }
        }
        return names;
    }

    // -------------------------------------------------------------------------
    // The shared delta-encoded annotation list (keys 5, 6, 7, 8, 10)
    // -------------------------------------------------------------------------

    /**
     * Reads a delta-encoded annotation list.
     *
     * The list opens with an absolute base offset, then repeats {@code dd delta} followed
     * by one entry, accumulating the delta into the running offset. A {@code delta} of zero
     * that does not immediately follow a reset is an escape: the next {@code dd} replaces
     * the base outright, and the entry after it is deltas-from-there.
     *
     * That escape is what allows a list to go backwards, since deltas are unsigned.
     */
    private static <T extends Located> List<T> readAnnotations(
            IdaReader in, EntryReader<T> reader) throws IOException {
        List<T> out = new ArrayList<>();
        long offset = in.dd();
        boolean justReset = true;

        while (in.hasMore()) {
            int mark = in.position();
            long delta;
            try {
                delta = in.dd();
            } catch (IOException e) {
                in.seek(mark);
                break;
            }

            if (delta != 0 || justReset) {
                offset += delta;
                T entry;
                try {
                    entry = reader.read(in);
                } catch (IOException e) {
                    // A truncated trailing entry: keep what we already decoded.
                    in.seek(mark);
                    break;
                }
                entry.offset = offset;
                out.add(entry);
                justReset = false;
            } else {
                offset = in.dd();
                justReset = true;
            }
        }
        return out;
    }

    private interface EntryReader<T extends Located> {
        T read(IdaReader in) throws IOException;
    }

    private static InsnComment readInsnComment(IdaReader in) throws IOException {
        InsnComment c = new InsnComment();
        c.text = in.varString();
        return c;
    }

    private static ExtraComment readExtraComment(IdaReader in) throws IOException {
        ExtraComment c = new ExtraComment();
        c.anterior = in.varString();
        c.posterior = in.varString();
        return c;
    }

    private static StackPoint readStackPoint(IdaReader in) throws IOException {
        StackPoint p = new StackPoint();
        p.spDelta = in.sdq();
        return p;
    }

    private static OperandRepr readOperandRepr(IdaReader in) throws IOException {
        OperandRepr r = new OperandRepr();
        r.flags = in.u8();
        if ((r.flags & 0x0F) == 0x05) {
            r.operand1 = readRefInfo(in);
        }
        if ((r.flags & 0xF0) == 0x50) {
            r.operand2 = readRefInfo(in);
        }
        return r;
    }

    private static RefInfo readRefInfo(IdaReader in) throws IOException {
        RefInfo ri = new RefInfo();
        ri.target = in.sdq();
        ri.base   = in.sdq();
        ri.tdelta = in.sdq();
        ri.flags  = in.dd();
        return ri;
    }

    // -------------------------------------------------------------------------
    // MD_FRAME_DESC
    // -------------------------------------------------------------------------

    private static FrameDesc readFrameDesc(IdaReader in) throws IOException {
        FrameDesc fd = new FrameDesc();
        fd.localSize    = in.sdq();
        fd.argSize      = in.sdq();
        fd.savedRegsSize = in.dw();

        int count = in.ddInt();
        for (int i = 0; i < count; i++) {
            fd.vars.add(readFrameVar(in));
        }
        return fd;
    }

    /** Each field is present only if its bit is set in the leading flags byte. */
    private static FrameVar readFrameVar(IdaReader in) throws IOException {
        FrameVar v = new FrameVar();
        int flags = in.u8();

        if ((flags & 0x01) != 0) {
            v.name = in.cstr();
        }
        if ((flags & 0x02) != 0) {
            v.type = TInfoParser.parse(in);
            if (in.peekU8() == 0) {
                in.u8();  // terminator after the type string
            }
            v.typeFieldNames = readTerminatedNameList(in);
        }
        if ((flags & 0x04) != 0) {
            v.comment = in.cstr();
        }
        if ((flags & 0x08) != 0) {
            v.repeatableComment = in.cstr();
        }
        if ((flags & 0x10) != 0) {
            v.offset = in.sdq();
            v.hasOffset = true;
        }
        if ((flags & 0x20) != 0) {
            int reprFlags = in.u8();
            if ((reprFlags & 0x0F) == 0x05) {
                v.repr = readRefInfo(in);
            }
        }
        if ((flags & 0x40) != 0) {
            v.sizeBytes = in.sdq();
            v.hasSize = true;
        }
        return v;
    }

    /** A run of {@code p_string}s terminated by a zero-length entry. */
    private static List<String> readTerminatedNameList(IdaReader in) throws IOException {
        List<String> names = new ArrayList<>();
        while (in.hasMore()) {
            if (in.peekU8() == 0) {
                in.u8();
                break;
            }
            names.add(in.pString());
        }
        return names;
    }
}
