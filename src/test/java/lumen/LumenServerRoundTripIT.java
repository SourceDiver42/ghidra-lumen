package lumen;

import lumen.ida.FuncMetadata;
import lumen.ida.MetadataParser;
import lumen.ida.TypeCodes;

import org.junit.BeforeClass;
import org.junit.Test;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * Pushes metadata to a real Lumen server and pulls it back.
 *
 * The JUnit parser tests check the decoders against the reference implementation, and
 * {@code ghidra_scripts/LumenApplyTest.java} checks the Ghidra side; neither touches the
 * wire. This covers what only a live server can: that the framing, the RPC_PULL_MD flags
 * word, and the func_sig_t pattern type are all encoded the way the server expects, and
 * that a metadata blob survives a round trip byte for byte.
 *
 * <p>Skipped automatically unless a server is listening. To run one:
 * <pre>
 *   git clone https://github.com/naim94a/lumen &amp;&amp; cd lumen
 *   mkdir -p dockershare &amp;&amp; PKCSPASSWD="" docker compose up -d
 * </pre>
 * Override the target with {@code -Dlumen.test.host=...} / {@code -Dlumen.test.port=...}.
 */
public class LumenServerRoundTripIT {

    private static final String HOST = System.getProperty("lumen.test.host", "127.0.0.1");
    private static final int    PORT = Integer.getInteger("lumen.test.port", 1234);

    /**
     * The same blob the Ghidra apply self-test uses: an "int __cdecl f(int a, char *b)"
     * prototype, both function comments, instruction comments, and a two-variable frame.
     */
    private static final String BLOB =
        "010d000c300703070a32000261026203154c756d656e20656e642d746f2d656e64207465737404"
      + "0f72657065617461626c65206e6f7465051a000008617420656e747279040d666f75722062797465"
      + "7320696e071f00000d616e746572696f72206c696e650e706f73746572696f72206c696e65092021"
      + "0001000802516d795f6c6f63616c0019000500516d795f6275660011000900";

    /** Whether the server speaks TLS; detected once, since either is legitimate. */
    private static boolean useTls = true;

    /**
     * Skips the class unless a server answers, and works out whether it wants TLS.
     *
     * Both configurations are valid: TLS is the default, but a plaintext listener is the
     * only way to accept IDA 9.x clients, which refuse to trust a self-signed certificate.
     * Detecting rather than hardcoding means the suite passes against whichever is running.
     */
    @BeforeClass
    public static void requireServer() {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(HOST, PORT), 1500);
        } catch (Exception e) {
            assumeTrue("no Lumen server on " + HOST + ":" + PORT + " — skipping", false);
        }

        for (boolean tls : new boolean[] { true, false }) {
            LumenClient c = new LumenClient(HOST, PORT, tls, true, "guest", "guest");
            try {
                c.connect();
                useTls = tls;
                return;
            } catch (Exception ignored) {
                // try the other transport
            } finally {
                c.disconnect();
            }
        }
        assumeTrue("server on " + HOST + ":" + PORT
            + " accepted neither TLS nor plain TCP — skipping", false);
    }

    private static LumenClient client() {
        return new LumenClient(HOST, PORT, useTls, true, "guest", "guest");
    }

    /**
     * A fingerprint unique to this run, so repeated runs do not collide with rows an
     * earlier run already inserted (the server keeps the first name it was given).
     */
    private static byte[] uniqueHash() {
        byte[] h = new byte[16];
        long now = System.nanoTime();
        for (int i = 0; i < 8; i++) {
            h[i] = (byte) (now >>> (8 * i));
        }
        for (int i = 8; i < 16; i++) {
            h[i] = (byte) (0xA0 + i);
        }
        return h;
    }

    @Test
    public void handshakeSucceeds() throws Exception {
        LumenClient c = client();
        try {
            c.connect();
        } finally {
            c.disconnect();
        }
    }

    @Test
    public void metadataSurvivesPushAndPull() throws Exception {
        byte[] hash = uniqueHash();
        byte[] blob = HexFormat.of().parseHex(BLOB);
        String name = "lumen_roundtrip_" + Long.toHexString(System.nanoTime());

        FunctionInfo pushed = new FunctionInfo(null, name, 27, hash);
        pushed.setMetadata(blob);

        LumenClient c = client();
        long[] status;
        try {
            c.connect();
            status = c.pushFunctions(List.of(pushed), "", "/tmp/roundtrip", new byte[16], "junit");
        } finally {
            c.disconnect();
        }
        assertEquals("one status per pushed function", 1, status.length);
        assertEquals("function should be new to the server", 1, status[0]);

        List<FunctionInfo> query = new ArrayList<>();
        query.add(new FunctionInfo(null, "unused", 27, hash));

        List<PulledFunction> results;
        c = client();
        try {
            c.connect();
            results = c.pullFunctions(query);
        } finally {
            c.disconnect();
        }

        assertEquals("one result per queried function", 1, results.size());
        PulledFunction pf = results.get(0);
        assertTrue("server should have found the function we just pushed", pf.found);
        assertEquals("name should round trip", name, pf.name);
        assertEquals("length should round trip", 27, pf.length);
        assertArrayEquals("metadata blob should round trip byte for byte", blob, pf.metadata);

        // And the blob the server handed back must still decode.
        FuncMetadata md = MetadataParser.parse(pf.metadata);
        assertTrue("decode should be clean, got: " + md.warnings, md.warnings.isEmpty());
        assertNotNull("prototype should decode", md.prototype);
        assertEquals(TypeCodes.BT_FUNC, md.prototype.baseType);
        assertEquals(TypeCodes.CM_CC_CDECL, md.prototype.func.cc);
        assertEquals(2, md.prototype.func.args.size());
        assertEquals(List.of("a", "b"), md.parameterNames);
        assertEquals("Lumen end-to-end test", md.funcComment);
        assertNotNull("frame should decode", md.frame);
        assertEquals(2, md.frame.vars.size());
    }

    /**
     * A realistically sized push: a whole program goes out in a single frame, so the
     * length prefix, the varint array counts and the server's own limits all have to hold
     * at hundreds of entries rather than the one or two the other tests use.
     *
     * <p><b>Off by default</b>, because it writes 300 rows the server has no way to expire.
     * Repeated runs bury whatever real data the server holds — that happened here, and the
     * synthetic rows were briefly mistaken for genuine IDA pushes. Enable deliberately, and
     * only against a server you are willing to fill:
     * <pre>./gradlew test -Dlumen.test.bulk=true</pre>
     * The rows are named {@code bulk_function_N} so they can be identified and deleted.
     */
    @Test
    public void aWholeProgramsWorthOfFunctionsRoundTrips() throws Exception {
        assumeTrue("bulk push disabled; set -Dlumen.test.bulk=true to write 300 rows",
            Boolean.getBoolean("lumen.test.bulk"));

        final int count = 300;
        byte[] blob = HexFormat.of().parseHex(BLOB);
        long stamp = System.nanoTime();

        List<FunctionInfo> pushed = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            byte[] hash = new byte[16];
            for (int b = 0; b < 8; b++) {
                hash[b] = (byte) (stamp >>> (8 * b));
            }
            hash[8] = (byte) 0xBC;
            hash[12] = (byte) (i >>> 8);
            hash[13] = (byte) i;
            FunctionInfo fi = new FunctionInfo(null, "bulk_function_" + i, 27 + i, hash);
            fi.setMetadata(blob);
            pushed.add(fi);
        }

        LumenClient c = client();
        long[] status;
        try {
            c.connect();
            status = c.pushFunctions(pushed, "", "/tmp/roundtrip", new byte[16], "junit");
        } finally {
            c.disconnect();
        }
        assertEquals("one status per function", count, status.length);

        List<PulledFunction> results;
        c = client();
        try {
            c.connect();
            results = c.pullFunctions(pushed);
        } finally {
            c.disconnect();
        }

        assertEquals("one result per queried function", count, results.size());
        for (int i = 0; i < count; i++) {
            PulledFunction pf = results.get(i);
            assertTrue("function " + i + " should have been found", pf.found);
            assertEquals("names must stay aligned with the query order",
                "bulk_function_" + i, pf.name);
            assertEquals("length should round trip for function " + i, 27 + i, pf.length);
            assertArrayEquals("metadata for function " + i, blob, pf.metadata);
        }
    }

    @Test
    public void unknownFingerprintIsReportedAsNotFound() throws Exception {
        byte[] absent = new byte[16];
        for (int i = 0; i < 16; i++) {
            absent[i] = (byte) (0xF0 | i);   // fixed value nothing will ever push
        }

        LumenClient c = client();
        List<PulledFunction> results;
        try {
            c.connect();
            results = c.pullFunctions(List.of(new FunctionInfo(null, "x", 1, absent)));
        } finally {
            c.disconnect();
        }
        assertEquals(1, results.size());
        assertTrue("a fingerprint nobody pushed must not report as found", !results.get(0).found);
    }
}
