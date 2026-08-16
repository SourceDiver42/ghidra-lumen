package lumen.ida;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Builds byte sequences in IDA's encodings — the mirror of {@link IdaReader}.
 *
 * Every method here is the exact inverse of the reader method with the same name, and the
 * test suite asserts that by round-tripping the golden corpus back to identical bytes.
 *
 * <p>Note that lumina_structs' own {@code _build} implementations are stubs or buggy
 * ({@code TypeVarInt15._build} drops the single-byte case entirely), so these are written
 * against the <i>readers</i> rather than ported from the Python.
 */
public final class IdaWriter {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    public byte[] toByteArray() { return out.toByteArray(); }
    public int size()           { return out.size(); }

    // -------------------------------------------------------------------------
    // Raw
    // -------------------------------------------------------------------------

    public IdaWriter u8(int v) {
        out.write(v & 0xFF);
        return this;
    }

    public IdaWriter bytes(byte[] data) {
        if (data != null && data.length > 0) {
            out.write(data, 0, data.length);
        }
        return this;
    }

    // -------------------------------------------------------------------------
    // RPC / metadata varints
    // -------------------------------------------------------------------------

    /** {@code pack_dw} — variable-length u16. */
    public IdaWriter dw(int v) {
        v &= 0xFFFF;
        if (v <= 0x7F) {
            u8(v);
        } else if (v <= 0x3FFF) {
            u8(0x80 | ((v >> 8) & 0x3F));
            u8(v);
        } else {
            u8(0xFF);
            u8(v >> 8);
            u8(v);
        }
        return this;
    }

    /** {@code pack_dd} — variable-length u32. */
    public IdaWriter dd(long value) {
        long v = value & 0xFFFFFFFFL;
        if (v <= 0x7FL) {
            u8((int) v);
        } else if (v <= 0x3FFFL) {
            u8((int) (0x80 | ((v >> 8) & 0x3F)));
            u8((int) v);
        } else if (v <= 0x1FFFFFFFL) {
            u8((int) (0xC0 | ((v >> 24) & 0x1F)));
            u8((int) (v >> 16));
            u8((int) (v >> 8));
            u8((int) v);
        } else {
            u8(0xFF);
            u8((int) (v >> 24));
            u8((int) (v >> 16));
            u8((int) (v >> 8));
            u8((int) v);
        }
        return this;
    }

    /** {@code pack_dq} — two {@code dd} halves, low 32 bits first. */
    public IdaWriter dq(long v) {
        dd(v & 0xFFFFFFFFL);
        dd((v >>> 32) & 0xFFFFFFFFL);
        return this;
    }

    /** Signed 64-bit as the metadata blob stores it: {@code dq} of {@code v + 1}. */
    public IdaWriter sdq(long v) {
        return dq(v + 1);
    }

    /** NUL-terminated UTF-8. */
    public IdaWriter cstr(String s) {
        if (s != null) {
            bytes(s.getBytes(StandardCharsets.UTF_8));
        }
        return u8(0);
    }

    /** {@code dd}-length-prefixed UTF-8. */
    public IdaWriter varString(String s) {
        return varBytes(s == null ? new byte[0] : s.getBytes(StandardCharsets.UTF_8));
    }

    /** {@code dd}-length-prefixed byte buffer. */
    public IdaWriter varBytes(byte[] data) {
        dd(data == null ? 0 : data.length);
        return bytes(data);
    }

    /** UTF-8 with no length and no terminator — the framing chunk length delimits it. */
    public IdaWriter rawString(String s) {
        if (s != null) {
            bytes(s.getBytes(StandardCharsets.UTF_8));
        }
        return this;
    }

    // -------------------------------------------------------------------------
    // Type-string encodings
    // -------------------------------------------------------------------------

    /**
     * {@code dt} — the value is stored biased by one, in one or two bytes.
     * Range 0..0xFFFE.
     */
    public IdaWriter dt(int v) {
        if (v < 0 || v > 0xFFFE) {
            throw new IllegalArgumentException("dt out of range: " + v);
        }
        int stored = v + 1;
        if (stored <= 0x7F) {
            u8(stored);
        } else {
            u8(0x80 | (stored & 0x7F));
            u8(stored >> 7);
        }
        return this;
    }

    /**
     * {@code de} — seven bits per continuation byte, six in the terminating byte.
     *
     * The terminating byte carries bit 6 set, matching IDA; the reader masks it off, so it
     * carries no information, but emitting it keeps output byte-identical to IDA's.
     */
    public IdaWriter de(long value) {
        long v = value & 0xFFFFFFFFL;
        boolean cascade = false;
        if ((v >>> 27) != 0) {
            u8((int) ((v >>> 27) & 0x7F) | 0x80);
            cascade = true;
        }
        if (cascade || (v >>> 20) != 0) {
            u8((int) ((v >>> 20) & 0x7F) | 0x80);
            cascade = true;
        }
        if (cascade || (v >>> 13) != 0) {
            u8((int) ((v >>> 13) & 0x7F) | 0x80);
            cascade = true;
        }
        if (cascade || (v >>> 6) != 0) {
            u8((int) ((v >>> 6) & 0x7F) | 0x80);
        }
        u8((int) (v & 0x3F) | 0x40);
        return this;
    }

    /** {@code p_string} — a {@code dt} length followed by the bytes. */
    public IdaWriter pString(String s) {
        byte[] raw = (s == null ? "" : s).getBytes(StandardCharsets.UTF_8);
        dt(raw.length);
        return bytes(raw);
    }
}
