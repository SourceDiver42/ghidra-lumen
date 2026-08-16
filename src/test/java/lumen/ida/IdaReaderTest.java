package lumen.ida;

import org.junit.Test;

import java.io.IOException;
import java.util.HexFormat;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.fail;

/**
 * Byte-level checks on IDA's variable-length integer encodings.
 *
 * The expected encodings were produced by ubcctf/lumina_structs' {@code IdaVarInt*}
 * builders. They matter more than they look: every field boundary in both the RPC and the
 * metadata blob depends on these, so an off-by-one in a range check desynchronises
 * everything downstream rather than failing where the mistake is.
 */
public class IdaReaderTest {

    private static IdaReader reader(String hex) {
        return new IdaReader(HexFormat.of().parseHex(hex));
    }

    @Test
    public void readsDdAcrossEveryEncodingWidth() throws IOException {
        assertDd(0x00L, "00");
        assertDd(0x7FL, "7f");
        assertDd(0x80L, "8080");
        assertDd(0x3FFFL, "bfff");
        assertDd(0x4000L, "c0004000");
        assertDd(0x1FFFFFL, "c01fffff");
        assertDd(0x200000L, "c0200000");
        assertDd(0x1FFFFFFFL, "dfffffff");
        assertDd(0x20000000L, "ff20000000");
        assertDd(0xFFFFFFFFL, "ffffffffff");
    }

    @Test
    public void readsDwAcrossEveryEncodingWidth() throws IOException {
        assertEquals(0x00, reader("00").dw());
        assertEquals(0x7F, reader("7f").dw());
        assertEquals(0x80, reader("8080").dw());
        assertEquals(0x3FFF, reader("bfff").dw());
        assertEquals(0x4000, reader("ff4000").dw());
        assertEquals(0xFFFF, reader("ffffff").dw());
    }

    /** pack_dq writes the low half first; getting this backwards is silently wrong. */
    @Test
    public void readsDqLowHalfFirst() throws IOException {
        assertEquals(0L, reader("0000").dq());
        assertEquals(1L, reader("0100").dq());
        assertEquals(0x1234L, reader("923400").dq());
        assertEquals(0x100000000L, reader("0001").dq());
        assertEquals(0xdeadbeefcafeL, reader("ffbeefcafec000dead").dq());
    }

    /** Signed metadata values are stored biased by one. */
    @Test
    public void readsSdqAsBiasedValue() throws IOException {
        assertEquals(-8L, reader("fffffffff9ffffffffff").sdq());
        assertEquals(0L, reader("0100").sdq());
        assertEquals(-1L, reader("0000").sdq());
    }

    /** dt stores length+1, which is where p_string's phantom NUL comes from. */
    @Test
    public void readsDtBiasedByOne() throws IOException {
        assertEquals(0, reader("01").dt());
        assertEquals(4, reader("05").dt());
        assertEquals(126, reader("7f").dt());
    }

    @Test
    public void readsPString() throws IOException {
        assertEquals("FILE", reader("0546494c45").pString());
        assertEquals("", reader("01").pString());
    }

    @Test
    public void readsCString() throws IOException {
        IdaReader r = reader("61626300" + "6465" + "00");
        assertEquals("abc", r.cstr());
        assertEquals("de", r.cstr());
        assertFalse(r.hasMore());
    }

    @Test
    public void unterminatedCStringIsAnError() {
        try {
            reader("616263").cstr();
            fail("expected an unterminated string to be rejected");
        } catch (IOException expected) {
            // Truncation must be reported rather than silently returning a partial string.
        }
    }

    @Test
    public void truncatedReadIsAnError() {
        try {
            reader("ff20").dd();
            fail("expected truncation to be reported");
        } catch (IOException expected) {
            // ok
        }
    }

    private static void assertDd(long expected, String hex) throws IOException {
        IdaReader r = reader(hex);
        assertEquals(hex, expected, r.dd());
        assertFalse(hex + ": bytes left over", r.hasMore());
    }
}
