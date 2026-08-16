package lumen.ida;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.junit.Test;

import java.util.HexFormat;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/** Checks the {@code func_data} blob parser against the golden corpus. */
public class MetadataParserTest {

    @Test
    public void matchesReferenceImplementation() throws Exception {
        JsonObject root = Vectors.load();
        int checked = 0;

        for (JsonElement element : Vectors.section(root, "metadata")) {
            JsonObject vector = element.getAsJsonObject();
            String name = vector.get("name").getAsString();
            byte[] blob = HexFormat.of().parseHex(vector.get("hex").getAsString());

            FuncMetadata md = MetadataParser.parse(blob);

            assertEquals(name + ": unexpected parse warnings",
                List.of(), md.warnings);
            assertEquals(name, vector.getAsJsonObject("expect"), Vectors.normalize(md));
            checked++;
        }
        assertTrue("corpus is suspiciously small", checked >= 10);
    }

    @Test
    public void parsesTypeInfoChunks() throws Exception {
        JsonObject root = Vectors.load();

        for (JsonElement element : Vectors.section(root, "typeinfoChunks")) {
            JsonObject vector = element.getAsJsonObject();
            String name = vector.get("name").getAsString();
            JsonObject expect = vector.getAsJsonObject("expect");

            FuncMetadata md = MetadataParser.parse(
                HexFormat.of().parseHex(vector.get("hex").getAsString()));

            assertEquals(name + ": unexpected parse warnings", List.of(), md.warnings);
            assertNotNull(name + ": no prototype decoded", md.prototype);
            assertEquals(name + ": is_auto", expect.get("isAuto").getAsBoolean(), md.typeIsAuto);

            JsonObject actual = Vectors.normalize(md.prototype);
            // Parameter names come from the fields string, so unlike a bare type string the
            // arguments here should carry them.
            assertEquals(name + ": prototype", expect.getAsJsonObject("prototype"), actual);

            assertEquals(name + ": parameter names",
                expect.getAsJsonArray("paramNames").size(), md.parameterNames.size());
        }
    }

    /**
     * A chunk that fails to decode must not take the rest of the blob with it. The
     * prototype is often the least reliable part of a blob and the comments the most
     * useful, so failing closed on the whole thing would be the wrong trade.
     */
    @Test
    public void isolatesFailureToTheOffendingChunk() throws Exception {
        // A MD_TYPE_INFO chunk whose body is nonsense, followed by a valid comment chunk.
        byte[] blob = HexFormat.of().parseHex("0103" + "000f00" + "030b68656c6c6f20776f726c64");

        FuncMetadata md = MetadataParser.parse(blob);

        assertEquals("hello world", md.funcComment);
        assertEquals(1, md.warnings.size());
        assertTrue(md.warnings.get(0).startsWith("chunk 1"));
    }

    /** Unknown keys are kept verbatim so a future IDA's data survives a pull/push cycle. */
    @Test
    public void preservesUnknownChunks() throws Exception {
        byte[] blob = HexFormat.of().parseHex("7f04deadbeef");

        FuncMetadata md = MetadataParser.parse(blob);

        assertEquals(List.of(), md.warnings);
        assertTrue(md.unknownChunks.containsKey(0x7f));
        assertEquals("deadbeef", HexFormat.of().formatHex(md.unknownChunks.get(0x7f)));
    }

    @Test
    public void emptyBlobIsNotAnError() throws Exception {
        FuncMetadata md = MetadataParser.parse(new byte[0]);
        assertEquals(List.of(), md.warnings);
        assertTrue(!md.hasAnything());
    }
}
