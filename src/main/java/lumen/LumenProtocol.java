package lumen;

import lumen.ida.IdaReader;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Lumen/Lumina binary protocol implementation.
 *
 * Wire format verified against naim94a/lumen (Rust reference implementation)
 * and ubcctf/lumina_structs (reversed directly from ida64.dll):
 *   https://github.com/naim94a/lumen
 *   https://github.com/ubcctf/lumina_structs
 *
 * Frame layout: [u32_BE length][u8 opcode][payload bytes]
 *
 * pack_dd encoding (variable-length u32):
 *   0x00-0x7F          → 1 byte:  0xxxxxxx
 *   0x80-0x3FFF        → 2 bytes: 10xxxxxx yyyyyyyy  (big-endian 14-bit)
 *   0x4000-0x1FFFFFFF  → 4 bytes: 110xxxxx YY ZZ WW  (big-endian 29-bit)
 *   0x20000000-MAX     → 5 bytes: 0xFF AA BB CC DD   (big-endian 32-bit after marker)
 *
 * pack_dw encoding (variable-length u16):
 *   0x00-0x7F        → 1 byte:  0xxxxxxx
 *   0x80-0x3FFF      → 2 bytes: 10xxxxxx yyyyyyyy  (big-endian 14-bit)
 *   0x4000-0xFFFF    → 3 bytes: 0xFF XX YY         (big-endian 16-bit after marker)
 *
 * pack_dq: two pack_dd values — LOW 32 bits first, then high 32 bits.
 *
 * Signed 64-bit values (metadata blob only) are pack_dq of (value + 1).
 *
 * String: UTF-8 bytes + NUL terminator.
 * Bytes:  pack_dd(length) + raw bytes.
 * Array:  pack_dd(count) + elements.
 * Tuple/fixed-size array: elements written directly, no length prefix.
 */
class LumenProtocol {

    // RPC opcodes
    static final byte RPC_OK         = 0x0A;
    static final byte RPC_FAIL       = 0x0B;
    static final byte RPC_HELLO_RES  = 0x0C;  // protocol version >= 5 (IDA 8.3+)
    static final byte RPC_HELO       = 0x0D;
    static final byte RPC_PULL_MD    = 0x0E;
    static final byte RPC_PULL_MD_RES= 0x0F;
    static final byte RPC_PUSH_MD    = 0x10;
    static final byte RPC_PUSH_MD_RES= 0x11;

    // Per-function status codes in RPC_PULL_MD_RES
    static final long RES_OK        = 0L;
    static final long RES_ADDED     = 1L;
    static final long RES_BADPTN    = 0xFFFFFFFDL;
    static final long RES_NOT_FOUND = 0xFFFFFFFEL;
    static final long RES_ERROR     = 0xFFFFFFFFL;

    /** func_sig_t pattern type. 0 = PAT_TYPE_UNKNOWN, 1 = PAT_TYPE_MD5. */
    static final int PAT_TYPE_MD5 = 1;

    /**
     * RPC_PULL_MD flags. Bit 0 asks the server for metadata that may be applied;
     * IDA discards the whole response when it is clear.
     */
    static final int PULL_FLAG_APPLY = 1;

    // -------------------------------------------------------------------------
    // Frame I/O
    // -------------------------------------------------------------------------

    /** Write a complete framed message. The opcode is NOT included in the length. */
    static void writeFrame(OutputStream out, byte opcode, byte[] payload) throws IOException {
        int len = payload.length;
        out.write((len >> 24) & 0xFF);
        out.write((len >> 16) & 0xFF);
        out.write((len >>  8) & 0xFF);
        out.write( len        & 0xFF);
        out.write(opcode & 0xFF);
        out.write(payload);
        out.flush();
    }

    /**
     * Read one framed message from the stream.
     * Returns a byte[] where [0] is the opcode and [1..] is the payload.
     */
    static byte[] readFrame(InputStream in) throws IOException {
        // Read 5-byte header: 4-byte BE length + 1-byte opcode
        byte[] header = readExactly(in, 5);
        int len = ((header[0] & 0xFF) << 24)
                | ((header[1] & 0xFF) << 16)
                | ((header[2] & 0xFF) <<  8)
                |  (header[3] & 0xFF);
        byte opcode = header[4];

        if (len < 0 || len > 200 * 1024 * 1024) {
            throw new IOException("Implausible frame length: " + len);
        }

        byte[] payload = readExactly(in, len);
        byte[] result = new byte[1 + len];
        result[0] = opcode;
        System.arraycopy(payload, 0, result, 1, len);
        return result;
    }

    private static byte[] readExactly(InputStream in, int n) throws IOException {
        if (n == 0) return new byte[0];
        byte[] buf = new byte[n];
        int read = 0;
        while (read < n) {
            int got = in.read(buf, read, n - read);
            if (got < 0) throw new EOFException("Connection closed after " + read + "/" + n + " bytes");
            read += got;
        }
        return buf;
    }

    // -------------------------------------------------------------------------
    // pack_dd / unpack_dd
    // -------------------------------------------------------------------------

    static void packDD(ByteArrayOutputStream out, long v) {
        v &= 0xFFFFFFFFL;
        if (v <= 0x7FL) {
            out.write((int) v);
        } else if (v <= 0x3FFFL) {
            out.write((int) (0x80 | ((v >> 8) & 0x3F)));
            out.write((int) (v & 0xFF));
        } else if (v <= 0x1FFFFFFFL) {
            out.write((int) (0xC0 | ((v >> 24) & 0x1F)));
            out.write((int) ((v >> 16) & 0xFF));
            out.write((int) ((v >>  8) & 0xFF));
            out.write((int) ( v        & 0xFF));
        } else {
            out.write(0xFF);
            out.write((int) ((v >> 24) & 0xFF));
            out.write((int) ((v >> 16) & 0xFF));
            out.write((int) ((v >>  8) & 0xFF));
            out.write((int) ( v        & 0xFF));
        }
    }

    // -------------------------------------------------------------------------
    // pack_dw / pack_dq
    // -------------------------------------------------------------------------

    static void packDW(ByteArrayOutputStream out, int v) {
        v &= 0xFFFF;
        if (v <= 0x7F) {
            out.write(v);
        } else if (v <= 0x3FFF) {
            out.write(0x80 | ((v >> 8) & 0x3F));
            out.write(v & 0xFF);
        } else {
            out.write(0xFF);
            out.write((v >> 8) & 0xFF);
            out.write( v       & 0xFF);
        }
    }

    /** Low 32 bits first, then high — this is the order IDA's pack_dq uses. */
    static void packDQ(ByteArrayOutputStream out, long v) {
        packDD(out, v & 0xFFFFFFFFL);
        packDD(out, (v >>> 32) & 0xFFFFFFFFL);
    }

    /** Signed 64-bit as used in the metadata blob: pack_dq of (v + 1). */
    static void packSDQ(ByteArrayOutputStream out, long v) {
        packDQ(out, v + 1);
    }

    // -------------------------------------------------------------------------
    // Bytes (length-prefixed) and C-strings (NUL-terminated)
    // -------------------------------------------------------------------------

    static void writeBytes(ByteArrayOutputStream out, byte[] data) {
        packDD(out, data.length);
        try { out.write(data); } catch (IOException ignored) {}
    }

    static void writeCStr(ByteArrayOutputStream out, String s) {
        try {
            out.write(s.getBytes(StandardCharsets.UTF_8));
            out.write(0);
        } catch (IOException ignored) {}
    }

    // -------------------------------------------------------------------------
    // Message builders
    // -------------------------------------------------------------------------

    /**
     * Build RPC_HELO payload.
     *
     * Uses protocol version 4 (compatible with IDA 7.2–8.x). Credentials are
     * appended when protocol_version > 2, as the server checks for them.
     */
    static byte[] buildHelo(String username, String password) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int protocolVersion = 4;
        packDD(out, protocolVersion);   // protocol_version
        writeBytes(out, new byte[0]);   // license_data (empty — we're not IDA)
        for (int i = 0; i < 6; i++) out.write(0);  // lic_number: fixed 6-byte tuple
        packDD(out, 0);                 // unk2
        // Creds appended for protocol_version > 2
        writeCStr(out, username);
        writeCStr(out, password);
        return out.toByteArray();
    }

    /**
     * Build RPC_PULL_MD payload.
     *
     * The leading field is a flags word, not an architecture selector as it was
     * previously labelled here: IDA discards the entire response unless bit 0 is set.
     * The array that follows selects which metadata keys to return; empty means all.
     *
     * @param hashes one MD5 fingerprint per function
     */
    static byte[] buildPullMD(List<byte[]> hashes) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        packDD(out, PULL_FLAG_APPLY);  // flags
        packDD(out, 0);                // requested metadata keys: empty = all
        packDD(out, hashes.size());    // funcs array length
        for (byte[] hash : hashes) {
            packDD(out, PAT_TYPE_MD5); // func_sig_t.version
            writeBytes(out, hash);     // func_sig_t data (the MD5 fingerprint)
        }
        return out.toByteArray();
    }

    /**
     * Parse RPC_PULL_MD_RES payload.
     *
     * The status array has one entry per queried function (0 = found).
     * The funcs array has one entry per FOUND function, in query order.
     * We reconstruct a full list aligned with the original query list.
     */
    static List<PulledFunction> parsePullMDResult(byte[] payload) throws IOException {
        IdaReader in = new IdaReader(payload);

        int statusCount = in.ddInt();
        long[] statuses = new long[statusCount];
        for (int i = 0; i < statusCount; i++) {
            statuses[i] = in.dd();
        }

        int funcCount = in.ddInt();
        List<PulledFunction> found = new ArrayList<>(funcCount);
        for (int i = 0; i < funcCount; i++) {
            PulledFunction pf = new PulledFunction();
            pf.name       = in.cstr();
            pf.length     = in.dd();
            pf.metadata   = in.varBytes();
            pf.popularity = in.dd();
            pf.found      = true;
            found.add(pf);
        }

        // Align results to query count
        List<PulledFunction> results = new ArrayList<>(statusCount);
        int foundIdx = 0;
        for (int i = 0; i < statusCount; i++) {
            if (statuses[i] == RES_OK && foundIdx < found.size()) {
                results.add(found.get(foundIdx++));
            } else {
                PulledFunction pf = new PulledFunction();
                pf.found = false;
                results.add(pf);
            }
        }
        return results;
    }

    /**
     * Build RPC_PUSH_MD payload.
     *
     * @param idbPath  IDB/project file path (may be empty)
     * @param filePath original binary path
     * @param md5      16-byte MD5 of the binary (or zeros if unavailable)
     * @param hostname submitter hostname
     * @param funcs    functions to push
     */
    static byte[] buildPushMD(String idbPath, String filePath, byte[] md5,
                               String hostname, List<FunctionInfo> funcs) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        packDD(out, 0);                               // unk0
        writeCStr(out, idbPath);
        writeCStr(out, filePath);
        byte[] safeMd5 = (md5 != null && md5.length >= 16) ? md5 : new byte[16];
        out.write(safeMd5, 0, 16);
        writeCStr(out, hostname);
        packDD(out, funcs.size());                    // funcs array length
        for (FunctionInfo fi : funcs) {
            writeCStr(out, fi.name);                  // PushMetadataFunc.name
            packDD(out, fi.length);                   // func_len
            writeBytes(out, fi.metadata != null ? fi.metadata : new byte[0]); // func_data
            packDD(out, PAT_TYPE_MD5);                // func_sig_t.version
            writeBytes(out, fi.hash);                 // func_sig_t data
        }
        packDD(out, 0);                               // unk1: empty u64 array
        return out.toByteArray();
    }

    /**
     * Parse RPC_PUSH_MD_RES payload.
     * Returns one status per pushed function: 0 = already existed, 1 = new.
     */
    static long[] parsePushMDResult(byte[] payload) throws IOException {
        IdaReader in = new IdaReader(payload);
        int count = in.ddInt();
        long[] statuses = new long[count];
        for (int i = 0; i < count; i++) {
            statuses[i] = in.dd();
        }
        return statuses;
    }

    /** Parse RPC_FAIL payload into a human-readable message. */
    static String parseFailMessage(byte[] payload) {
        try {
            IdaReader in = new IdaReader(payload);
            long code = in.dd();
            String msg = in.cstr();
            return "Error " + code + ": " + msg;
        } catch (IOException e) {
            return "Unknown error (could not parse FAIL payload)";
        }
    }
}
