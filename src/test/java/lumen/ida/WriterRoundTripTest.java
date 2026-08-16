package lumen.ida;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Decodes every vector in the golden corpus and encodes it again, asserting the bytes come
 * back identical.
 *
 * This is the strongest check available on the writers without IDA. The corpus expectations
 * were produced by lumina_structs, so a vector that decodes correctly <i>and</i> re-encodes
 * to the original bytes pins both directions against the reference implementation.
 *
 * Vectors using constructs {@link TInfoWriter} deliberately refuses to encode are counted
 * and reported rather than silently skipped, so shrinking coverage cannot go unnoticed.
 */
public class WriterRoundTripTest {

    /** Every metadata blob in the corpus must survive decode → encode unchanged. */
    @Test
    public void metadataBlobsRoundTripToIdenticalBytes() throws Exception {
        JsonObject root = Vectors.load();
        List<String> skipped = new ArrayList<>();
        int checked = 0;

        for (JsonElement el : Vectors.section(root, "metadata")) {
            JsonObject v = el.getAsJsonObject();
            String name = v.get("name").getAsString();
            byte[] original = HexFormat.of().parseHex(v.get("hex").getAsString());

            FuncMetadata md = MetadataParser.parse(original);
            assertTrue(name + ": decode produced warnings " + md.warnings, md.warnings.isEmpty());

            byte[] again;
            try {
                again = MetadataWriter.write(md);
            } catch (TInfoWriter.UnsupportedTypeException e) {
                skipped.add(name + " (" + e.getMessage() + ")");
                continue;
            }

            if (!Arrays.equals(original, again)) {
                fail(name + ": re-encoded bytes differ\n  expected " + hex(original)
                    + "\n  actual   " + hex(again));
            }
            checked++;
        }

        assertTrue("no metadata vectors were round-tripped", checked > 0);
        // Metadata blobs carry only prototypes Lumina itself transmits, so nothing here
        // should hit an unencodable construct.
        assertEquals("unexpected unencodable metadata vectors: " + skipped, 0, skipped.size());
    }

    /** Type strings round-trip too, except for the constructs the writer refuses. */
    @Test
    public void typeStringsRoundTripToIdenticalBytes() throws Exception {
        JsonObject root = Vectors.load();
        List<String> skipped = new ArrayList<>();
        int checked = 0;

        for (JsonElement el : Vectors.section(root, "tinfo")) {
            JsonObject v = el.getAsJsonObject();
            String name = v.get("name").getAsString();
            byte[] original = HexFormat.of().parseHex(v.get("hex").getAsString());

            TInfo t = TInfoParser.parse(original);

            byte[] again;
            try {
                again = TInfoWriter.write(t);
            } catch (TInfoWriter.UnsupportedTypeException e) {
                skipped.add(name);
                continue;
            }

            if (!Arrays.equals(original, again)) {
                fail(name + ": re-encoded bytes differ\n  expected " + hex(original)
                    + "\n  actual   " + hex(again));
            }
            checked++;
        }

        // The corpus deliberately includes constructs the writer will not emit; the point of
        // this bound is that the great majority still round-trip.
        assertTrue("too few type vectors round-tripped: " + checked + " of "
            + (checked + skipped.size()) + ", skipped " + skipped,
            checked >= (checked + skipped.size()) * 3 / 4);
    }

    @Test
    public void typeInfoChunksRoundTrip() throws Exception {
        JsonObject root = Vectors.load();
        for (JsonElement el : Vectors.section(root, "typeinfoChunks")) {
            JsonObject v = el.getAsJsonObject();
            String name = v.get("name").getAsString();
            byte[] original = HexFormat.of().parseHex(v.get("hex").getAsString());

            FuncMetadata md = MetadataParser.parse(original);
            assertTrue(name + ": " + md.warnings, md.warnings.isEmpty());
            assertArrayEquals(name, original, MetadataWriter.write(md));
        }
    }

    // -------------------------------------------------------------------------
    // Encoder behaviour that the corpus does not reach
    // -------------------------------------------------------------------------

    /** Comment offsets that do not advance need the reset escape, and must still decode. */
    @Test
    public void outOfOrderCommentOffsetsSurviveViaResetEscape() throws Exception {
        FuncMetadata md = new FuncMetadata();
        for (long offset : new long[] { 40, 8, 8, 100 }) {
            FuncMetadata.InsnComment c = new FuncMetadata.InsnComment();
            c.offset = offset;
            c.text = "at " + offset;
            md.insnComments.add(c);
        }

        FuncMetadata back = MetadataParser.parse(MetadataWriter.write(md));
        assertTrue(back.warnings.toString(), back.warnings.isEmpty());
        assertEquals(4, back.insnComments.size());
        assertEquals(40, back.insnComments.get(0).offset);
        assertEquals(8, back.insnComments.get(1).offset);
        assertEquals(8, back.insnComments.get(2).offset);
        assertEquals(100, back.insnComments.get(3).offset);
        assertEquals("at 8", back.insnComments.get(2).text);
    }

    /** Negative frame offsets and sizes go through the signed varint path. */
    @Test
    public void negativeFrameValuesRoundTrip() throws Exception {
        FuncMetadata md = new FuncMetadata();
        FuncMetadata.FrameDesc fd = new FuncMetadata.FrameDesc();
        fd.localSize = 64;
        fd.argSize = 0;
        fd.savedRegsSize = 8;

        FuncMetadata.FrameVar v = new FuncMetadata.FrameVar();
        v.name = "negative_offset";
        v.offset = -24;
        v.hasOffset = true;
        v.sizeBytes = 4;
        v.hasSize = true;
        fd.vars.add(v);
        md.frame = fd;

        FuncMetadata back = MetadataParser.parse(MetadataWriter.write(md));
        assertTrue(back.warnings.toString(), back.warnings.isEmpty());
        assertEquals(1, back.frame.vars.size());
        assertEquals(-24, back.frame.vars.get(0).offset);
        assertEquals(4, back.frame.vars.get(0).sizeBytes);
        assertEquals("negative_offset", back.frame.vars.get(0).name);
    }

    /** Unrecognised chunks are passed through so a pull/push cycle does not drop them. */
    @Test
    public void unknownChunksArePreserved() throws Exception {
        byte[] payload = { 0x11, 0x22, 0x33 };
        FuncMetadata md = new FuncMetadata();
        md.funcComment = "hello";
        md.unknownChunks.put(0x7B, payload);

        FuncMetadata back = MetadataParser.parse(MetadataWriter.write(md));
        assertEquals("hello", back.funcComment);
        assertArrayEquals(payload, back.unknownChunks.get(0x7B));
    }

    /** A prototype the writer cannot encode must throw, not emit plausible-looking bytes. */
    @Test
    public void unencodableConstructsThrow() throws Exception {
        // __usercall carries per-argument register locations with no portable meaning.
        TInfo t = new TInfo();
        t.baseType = TypeCodes.BT_FUNC;
        t.func = new TInfo.FuncData();
        t.func.cc = TypeCodes.CM_CC_SPECIAL;
        t.func.cm = TypeCodes.CM_CC_SPECIAL << 4;
        t.func.returnType = new TInfo();
        t.func.returnType.baseType = TypeCodes.BT_VOID;

        try {
            TInfoWriter.write(t);
            fail("expected __usercall to be rejected");
        } catch (TInfoWriter.UnsupportedTypeException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("locations"));
        }
    }

    private static String hex(byte[] b) {
        return HexFormat.of().formatHex(b);
    }
}
