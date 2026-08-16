package lumen.ida;

import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;

import static lumen.ida.FuncMetadata.*;

/**
 * Encodes a {@link FuncMetadata} into a Lumina {@code func_data} blob — the inverse of
 * {@link MetadataParser}.
 *
 * Chunks are emitted in ascending key order, which is what IDA does and what makes the
 * output stable enough to diff.
 *
 * @see TInfoWriter for the constructs the prototype encoder will not emit
 */
public final class MetadataWriter {

    private MetadataWriter() {}

    /**
     * Encodes the blob.
     *
     * @throws TInfoWriter.UnsupportedTypeException if the prototype uses a construct that
     *         cannot be safely encoded; the caller should push the function without its
     *         type information rather than push something wrong.
     */
    public static byte[] write(FuncMetadata md) {
        IdaWriter w = new IdaWriter();

        if (md.prototype != null) {
            chunk(w, MD_TYPE_INFO, body -> writeTypeInfo(body, md));
        }
        if (md.vdElapsed != null) {
            chunk(w, MD_VD_ELAPSED, body -> body.dq(md.vdElapsed));
        }
        if (md.funcComment != null && !md.funcComment.isEmpty()) {
            chunk(w, MD_FUNC_CMT, body -> body.rawString(md.funcComment));
        }
        if (md.funcRepeatableComment != null && !md.funcRepeatableComment.isEmpty()) {
            chunk(w, MD_FUNC_REPCMT, body -> body.rawString(md.funcRepeatableComment));
        }
        if (!md.insnComments.isEmpty()) {
            chunk(w, MD_INSN_CMT, body ->
                writeAnnotations(body, md.insnComments, MetadataWriter::writeInsnComment));
        }
        if (!md.insnRepeatableComments.isEmpty()) {
            chunk(w, MD_INSN_REPCMT, body ->
                writeAnnotations(body, md.insnRepeatableComments, MetadataWriter::writeInsnComment));
        }
        if (!md.extraComments.isEmpty()) {
            chunk(w, MD_EXTRA_CMT, body ->
                writeAnnotations(body, md.extraComments, MetadataWriter::writeExtraComment));
        }
        if (!md.stackPoints.isEmpty()) {
            chunk(w, MD_USER_STKPNTS, body ->
                writeAnnotations(body, md.stackPoints, MetadataWriter::writeStackPoint));
        }
        if (md.frame != null) {
            chunk(w, MD_FRAME_DESC, body -> writeFrameDesc(body, md.frame));
        }
        if (!md.operandReprs.isEmpty()) {
            chunk(w, MD_INSN_OPREPRS, body ->
                writeAnnotations(body, md.operandReprs, MetadataWriter::writeOperandRepr));
        }

        // Chunks from a newer IDA than this parser understands are passed through verbatim,
        // so a pull-then-push cycle does not quietly drop them.
        for (Map.Entry<Integer, byte[]> e : md.unknownChunks.entrySet()) {
            w.dd(e.getKey());
            w.varBytes(e.getValue());
        }

        return w.toByteArray();
    }

    /** Emits {@code dd key ; dd size ; body}, measuring the body first. */
    private static void chunk(IdaWriter w, int key, java.util.function.Consumer<IdaWriter> body) {
        IdaWriter inner = new IdaWriter();
        body.accept(inner);
        w.dd(key);
        w.varBytes(inner.toByteArray());
    }

    // -------------------------------------------------------------------------
    // MD_TYPE_INFO
    // -------------------------------------------------------------------------

    private static void writeTypeInfo(IdaWriter w, FuncMetadata md) {
        w.u8(md.typeIsAuto ? 1 : 0);
        TInfoWriter.write(w, md.prototype);
        w.u8(0);  // terminator between the type string and the fields string

        for (String name : md.parameterNames) {
            w.pString(name == null ? "" : name);
        }
    }

    // -------------------------------------------------------------------------
    // Delta-encoded annotation lists (keys 5, 6, 7, 8, 10)
    // -------------------------------------------------------------------------

    /**
     * Writes the shared delta encoding: an absolute base, then a delta per entry.
     *
     * The base is always zero and the first entry's offset is carried as its delta. That is
     * what IDA emits — visible in any captured blob, where a list starting at offset 0
     * opens {@code 00 00} rather than a non-zero base — and lumina_structs builds it the
     * same way. Since a non-zero base would decode identically, matching IDA here is what
     * keeps a decode/encode cycle byte-for-byte stable.
     *
     * Deltas are unsigned, so an entry that does not move forward needs the reset escape: a
     * zero delta, then a new absolute base. Entries are emitted in the order given, so a
     * caller that sorts by offset first will never trigger it.
     */
    private static <T extends Located> void writeAnnotations(
            IdaWriter w, List<T> entries, BiConsumer<IdaWriter, T> writer) {
        w.dd(0);  // base
        long current = 0;
        boolean justReset = true;

        for (T entry : entries) {
            long delta = entry.offset - current;
            if (delta > 0 || (delta == 0 && justReset)) {
                w.dd(delta);
            } else {
                // Escape. IDA resets the base to zero rather than to the target offset,
                // then carries the whole offset in the following delta — the same shape as
                // the start of the list.
                w.dd(0);             // marker
                w.dd(0);             // new base
                w.dd(entry.offset);  // delta from it
            }
            writer.accept(w, entry);
            current = entry.offset;
            justReset = false;
        }
    }

    private static void writeInsnComment(IdaWriter w, InsnComment c) {
        w.varString(c.text);
    }

    private static void writeExtraComment(IdaWriter w, ExtraComment c) {
        w.varString(c.anterior);
        w.varString(c.posterior);
    }

    private static void writeStackPoint(IdaWriter w, StackPoint p) {
        w.sdq(p.spDelta);
    }

    private static void writeOperandRepr(IdaWriter w, OperandRepr r) {
        w.u8(r.flags);
        if ((r.flags & 0x0F) == 0x05) {
            writeRefInfo(w, r.operand1);
        }
        if ((r.flags & 0xF0) == 0x50) {
            writeRefInfo(w, r.operand2);
        }
    }

    private static void writeRefInfo(IdaWriter w, RefInfo ri) {
        if (ri == null) {
            throw new IllegalStateException("operand flags promise a refinfo that is absent");
        }
        w.sdq(ri.target);
        w.sdq(ri.base);
        w.sdq(ri.tdelta);
        w.dd(ri.flags);
    }

    // -------------------------------------------------------------------------
    // MD_FRAME_DESC
    // -------------------------------------------------------------------------

    private static void writeFrameDesc(IdaWriter w, FrameDesc fd) {
        w.sdq(fd.localSize);
        w.sdq(fd.argSize);
        w.dw(fd.savedRegsSize);
        w.dd(fd.vars.size());
        for (FrameVar v : fd.vars) {
            writeFrameVar(w, v);
        }
    }

    private static void writeFrameVar(IdaWriter w, FrameVar v) {
        int flags = 0;
        if (v.name != null)              flags |= 0x01;
        if (v.type != null)              flags |= 0x02;
        if (v.comment != null)           flags |= 0x04;
        if (v.repeatableComment != null) flags |= 0x08;
        if (v.hasOffset)                 flags |= 0x10;
        if (v.repr != null)              flags |= 0x20;
        if (v.hasSize)                   flags |= 0x40;

        w.u8(flags);
        if (v.name != null) {
            w.cstr(v.name);
        }
        if (v.type != null) {
            TInfoWriter.write(w, v.type);
            w.u8(0);
            for (String n : v.typeFieldNames) {
                w.pString(n == null ? "" : n);
            }
            w.u8(0);  // terminates the field-name list
        }
        if (v.comment != null) {
            w.cstr(v.comment);
        }
        if (v.repeatableComment != null) {
            w.cstr(v.repeatableComment);
        }
        if (v.hasOffset) {
            w.sdq(v.offset);
        }
        if (v.repr != null) {
            w.u8(0x05);
            writeRefInfo(w, v.repr);
        }
        if (v.hasSize) {
            w.sdq(v.sizeBytes);
        }
    }
}
