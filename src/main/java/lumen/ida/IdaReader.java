package lumen.ida;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Cursor over a byte array implementing IDA's variable-length integer encodings.
 *
 * IDA uses two unrelated families of varints and it matters which one you reach for:
 *
 * <ul>
 * <li><b>RPC / metadata encodings</b> — {@code pack_dw}, {@code pack_dd}, {@code pack_dq}.
 *     Big-endian, marker bits in the first byte. Used by the Lumina wire protocol and by
 *     the {@code func_data} metadata blob.</li>
 * <li><b>Type string encodings</b> — {@code dt}, {@code de}, {@code da}. Used <i>only</i>
 *     inside a serialized {@code tinfo_t}. Different framing, different bit order, and
 *     {@code dt} additionally stores its value biased by one.</li>
 * </ul>
 *
 * Reversed from ida64.dll by ubcctf/lumina_structs; see {@code basetypes.py} (RPC family)
 * and {@code tinfo.py} (type-string family).
 *
 * Not thread-safe. All read methods throw {@link IOException} on truncation so that a
 * malformed blob from the network fails cleanly rather than throwing
 * {@link ArrayIndexOutOfBoundsException} out of the middle of a parse.
 */
public final class IdaReader {

    private final byte[] buf;
    private final int end;
    private int pos;

    public IdaReader(byte[] buf) {
        this(buf, 0, buf.length);
    }

    public IdaReader(byte[] buf, int offset, int length) {
        this.buf = buf;
        this.pos = offset;
        this.end = offset + length;
    }

    // -------------------------------------------------------------------------
    // Cursor state
    // -------------------------------------------------------------------------

    public int position()  { return pos; }
    public int remaining() { return end - pos; }
    public boolean hasMore() { return pos < end; }

    public void seek(int newPos) throws IOException {
        if (newPos < 0 || newPos > end) {
            throw new IOException("Seek out of bounds: " + newPos);
        }
        pos = newPos;
    }

    /** A reader over the next {@code length} bytes; this reader skips past them. */
    public IdaReader slice(int length) throws IOException {
        require(length);
        IdaReader sub = new IdaReader(buf, pos, length);
        pos += length;
        return sub;
    }

    private void require(int n) throws IOException {
        if (n < 0 || end - pos < n) {
            throw new IOException("Truncated: need " + n + " bytes, have " + (end - pos));
        }
    }

    // -------------------------------------------------------------------------
    // Raw
    // -------------------------------------------------------------------------

    public int u8() throws IOException {
        require(1);
        return buf[pos++] & 0xFF;
    }

    /** Reads a byte without consuming it; returns -1 at end of input. */
    public int peekU8() {
        return pos < end ? (buf[pos] & 0xFF) : -1;
    }

    public byte[] bytes(int n) throws IOException {
        require(n);
        byte[] result = new byte[n];
        System.arraycopy(buf, pos, result, 0, n);
        pos += n;
        return result;
    }

    // -------------------------------------------------------------------------
    // RPC / metadata varints
    // -------------------------------------------------------------------------

    /**
     * {@code unpack_dw} — variable-length u16.
     * Marker is the top two bits: {@code 0b0…} 1 byte, {@code 0b10…} 2 bytes,
     * {@code 0b11…} 3 bytes (the first byte contributes nothing in the 3-byte form).
     */
    public int dw() throws IOException {
        int b = u8();
        switch (b >> 6) {
            case 0:
            case 1:
                return b;
            case 2:
                return ((b & 0x7F) << 8) | u8();
            default:
                return (u8() << 8) | u8();
        }
    }

    /**
     * {@code unpack_dd} — variable-length u32, returned zero-extended into a long.
     * Marker is the top three bits: {@code 0b0…} 1 byte, {@code 0b10…} 2 bytes,
     * {@code 0b110…} 4 bytes, {@code 0b111…} 5 bytes.
     */
    public long dd() throws IOException {
        int b = u8();
        switch (b >> 5) {
            case 0: case 1: case 2: case 3:
                return b;
            case 4: case 5:
                return ((long) (b & 0x7F) << 8) | u8();
            case 6:
                return ((long) (b & 0x3F) << 24) | ((long) u8() << 16) | (u8() << 8) | u8();
            default:
                return ((long) u8() << 24) | ((long) u8() << 16) | (u8() << 8) | u8();
        }
    }

    /** {@code unpack_dd} narrowed to an int, rejecting values that would go negative. */
    public int ddInt() throws IOException {
        long v = dd();
        if (v > Integer.MAX_VALUE) {
            throw new IOException("Value too large for int: " + v);
        }
        return (int) v;
    }

    /** {@code unpack_dq} — two {@code dd} values, <b>low 32 bits first</b>. */
    public long dq() throws IOException {
        long low  = dd();
        long high = dd();
        return (high << 32) | (low & 0xFFFFFFFFL);
    }

    /**
     * Signed 64-bit value as used throughout the metadata blob: a {@code dq} of
     * {@code value + 1}, so the decode is {@code raw - 1} with wraparound.
     */
    public long sdq() throws IOException {
        return dq() - 1;
    }

    /** NUL-terminated UTF-8 string. */
    public String cstr() throws IOException {
        int start = pos;
        while (pos < end && buf[pos] != 0) {
            pos++;
        }
        if (pos >= end) {
            throw new IOException("Unterminated C string at offset " + start);
        }
        String s = new String(buf, start, pos - start, StandardCharsets.UTF_8);
        pos++;  // consume the NUL
        return s;
    }

    /** {@code dd}-length-prefixed UTF-8 string (IDA's "pascal string" at the RPC layer). */
    public String varString() throws IOException {
        return new String(varBytes(), StandardCharsets.UTF_8);
    }

    /** {@code dd}-length-prefixed byte buffer. */
    public byte[] varBytes() throws IOException {
        return bytes(ddInt());
    }

    /** Everything left, as UTF-8. Used by chunks whose length delimits the string. */
    public String restAsString() {
        String s = new String(buf, pos, end - pos, StandardCharsets.UTF_8);
        pos = end;
        return s;
    }

    // -------------------------------------------------------------------------
    // Type-string encodings — valid only inside a serialized tinfo_t
    // -------------------------------------------------------------------------

    /**
     * {@code dt} — 1–2 bytes, values 0..0xFFFE.
     *
     * The encoded form is the value <i>plus one</i>, which is why a {@code p_string}'s
     * stored length counts a NUL that is never actually written.
     */
    public int dt() throws IOException {
        int b = u8();
        if ((b & 0x80) != 0) {
            b = (b & 0x7F) | (u8() << 7);
        }
        return b - 1;
    }

    /**
     * {@code de} — 1–5 bytes, used for enum member deltas and type attribute values.
     * Seven bits per continuation byte; the terminating byte contributes six.
     */
    public long de() throws IOException {
        long val = 0;
        for (int i = 0; i < 5; i++) {
            int b = u8();
            if ((b & 0x80) == 0) {
                return (val << 6) | (b & 0x3F);
            }
            val = (val << 7) | (b & 0x7F);
        }
        throw new IOException("Overlong 'de' value at offset " + pos);
    }

    /**
     * {@code da} — 1 to 9 bytes carrying an array base and element count.
     * Returns {@code {base, numElements}}.
     *
     * Up to four continuation bytes (high bit set) accumulate seven bits each into the
     * base; a middle byte then splits into the base's low nibble and the element count's
     * high bits, and up to four more continuation bytes extend the count.
     *
     * Only reachable for <i>based</i> arrays — IDA sets {@code BTMT_NONBASED} for the
     * ordinary case, which uses a plain {@code dt} count instead.
     *
     * <p>The two open-source references disagree here. python-idb's {@code TypeString.da}
     * implements the variable-length form above, matching IDA's documented "1 to 9 bytes";
     * lumina_structs' {@code TypeArrayData} assumes a fixed 9 bytes and computes
     * {@code num_elems = (mid >> 4) | acc}, which drops a shift and cannot be right for
     * counts above 7. We follow python-idb.
     */
    public long[] da() throws IOException {
        long acc = 0;
        for (int i = 0; i < 4; i++) {
            int t = peekU8();
            if ((t & 0x80) == 0) {
                throw new IOException("Malformed 'da': only " + i + " base bytes at offset " + pos);
            }
            pos++;
            acc = (acc << 7) | (t & 0x7F);
        }

        int mid = peekU8();
        long base = (mid != 0) ? ((acc << 4) | (mid & 0x0F)) : 0;
        long num = (u8() >> 4) & 0x07;

        for (int i = 0; i < 4; i++) {
            int y = peekU8();
            if ((y & 0x80) == 0) {
                break;
            }
            pos++;
            num = (num << 7) | (y & 0x7F);
        }
        return new long[] { base, num };
    }

    /** {@code p_string} — a {@code dt} length followed by that many bytes. */
    public String pString() throws IOException {
        int len = dt();
        if (len < 0) {
            throw new IOException("Negative p_string length " + len);
        }
        return new String(bytes(len), StandardCharsets.UTF_8);
    }
}
