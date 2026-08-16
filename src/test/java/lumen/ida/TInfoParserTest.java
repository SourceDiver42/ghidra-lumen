package lumen.ida;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.junit.Test;

import java.util.HexFormat;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Checks the type-string parser against the corpus in
 * {@code src/test/resources/lumen/ida/vectors.json}.
 *
 * Most expectations come from running ubcctf/lumina_structs over the same bytes; a few are
 * hand-written for inputs that implementation throws on, and are flagged {@code "manual"}
 * in the corpus.
 */
public class TInfoParserTest {

    @Test
    public void matchesReferenceImplementation() throws Exception {
        JsonObject root = Vectors.load();
        int checked = 0;

        for (JsonElement element : Vectors.section(root, "tinfo")) {
            JsonObject vector = element.getAsJsonObject();
            String name = vector.get("name").getAsString();
            byte[] bytes = HexFormat.of().parseHex(vector.get("hex").getAsString());

            IdaReader reader = new IdaReader(bytes);
            TInfo parsed = TInfoParser.parse(reader);

            assertFalse(name + ": parser left " + reader.remaining() + " trailing bytes",
                reader.hasMore());
            assertEquals(name + " (expectation from " + vector.get("source").getAsString() + ")",
                vector.getAsJsonObject("expect"), Vectors.normalize(parsed));
            checked++;
        }
        assertTrue("corpus is suspiciously small", checked >= 20);
    }

    /**
     * The three fields of a {@code type_t} byte are easy to transpose, and getting them
     * wrong misparses every type rather than failing loudly.
     */
    @Test
    public void decomposesTypeByteCorrectly() {
        int b = 0xB2;  // modifiers=2 (volatile), flags=3, base=2 (BT_INT8)
        assertEquals(TypeCodes.BT_INT8, TypeCodes.baseTypeOf(b));
        assertEquals(TypeCodes.BTMT_CHAR, TypeCodes.flagsOf(b));
        assertEquals(TypeCodes.BTM_VOLATILE, TypeCodes.modifiersOf(b));
    }

    /** Same for the calling convention byte, which splits at different boundaries. */
    @Test
    public void decomposesCallingConventionByteCorrectly() {
        int cm = 0x76;  // cc=7 (fastcall), model=1, ptrsize=2
        assertEquals(TypeCodes.CM_CC_FASTCALL, TypeCodes.ccOf(cm));
        assertEquals(1, TypeCodes.modelOf(cm));
        assertEquals(2, TypeCodes.ptrSizeOf(cm));
    }

    @Test
    public void rejectsTruncatedInput() {
        // A pointer with no pointed-to type.
        try {
            TInfoParser.parse(new byte[] { 0x0A });
            org.junit.Assert.fail("expected truncation to be reported");
        } catch (Exception e) {
            assertTrue(e instanceof java.io.IOException);
        }
    }

    @Test
    public void rejectsReservedBaseType() {
        try {
            TInfoParser.parse(new byte[] { 0x0F });
            org.junit.Assert.fail("expected BT_RESERVED to be rejected");
        } catch (Exception e) {
            assertTrue(e.getMessage().contains("Unsupported base type"));
        }
    }
}
