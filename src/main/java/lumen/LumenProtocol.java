package lumen;

import java.io.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Lumen/Lumina binary protocol implementation.
 *
 * Wire format verified against naim94a/lumen (Rust reference implementation):
 *   https://github.com/naim94a/lumen
 *
 * Frame layout: [u32_BE length][u8 opcode][payload bytes]
 *
 * pack_dd encoding (variable-length u32):
 *   0x00-0x7F        → 1 byte:  0xxxxxxx
 *   0x80-0x3FFF      → 2 bytes: 10xxxxxx yyyyyyyy  (big-endian 14-bit)
 *   0x4000-0x1FFFFF  → 4 bytes: 0xC0 XX YY ZZ      (big-endian 24-bit after marker)
 *   0x200000-MAX     → 5 bytes: 0xFF AA BB CC DD   (big-endian 32-bit after marker)
 *
 * pack_dq: two pack_dd values — high 32 bits first, then low 32 bits.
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
        } else if (v <= 0x1FFFFFL) {
            out.write(0xC0);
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

    static long unpackDD(DataInputStream in) throws IOException {
        int msb = in.readUnsignedByte();
        if ((msb & 0x80) == 0) {
            return msb;
        }
        if ((msb & 0x40) == 0) {
            // 10xxxxxx yyyyyyyy → 14-bit value
            int b1 = in.readUnsignedByte();
            return ((long) (msb & 0x3F) << 8) | b1;
        }
        if ((msb & 0x20) == 0) {
            // 0xC0 + 3 bytes → 24-bit (msb contributes 5 zero bits for standard 0xC0 marker)
            int b1 = in.readUnsignedByte();
            int b2 = in.readUnsignedByte();
            int b3 = in.readUnsignedByte();
            return ((long) (msb & 0x1F) << 24) | ((long) b1 << 16) | ((long) b2 << 8) | b3;
        }
        // 0xFF + 4 bytes → 32-bit
        int b1 = in.readUnsignedByte();
        int b2 = in.readUnsignedByte();
        int b3 = in.readUnsignedByte();
        int b4 = in.readUnsignedByte();
        return ((long) b1 << 24) | ((long) b2 << 16) | ((long) b3 << 8) | b4;
    }

    // -------------------------------------------------------------------------
    // pack_dq / unpack_dq  (u64 = high pack_dd + low pack_dd)
    // -------------------------------------------------------------------------

    static void packDQ(ByteArrayOutputStream out, long v) {
        packDD(out, (v >>> 32) & 0xFFFFFFFFL);
        packDD(out, v & 0xFFFFFFFFL);
    }

    static long unpackDQ(DataInputStream in) throws IOException {
        long high = unpackDD(in);
        long low  = unpackDD(in);
        return (high << 32) | (low & 0xFFFFFFFFL);
    }

    // -------------------------------------------------------------------------
    // Bytes (length-prefixed) and C-strings (NUL-terminated)
    // -------------------------------------------------------------------------

    static void writeBytes(ByteArrayOutputStream out, byte[] data) {
        packDD(out, data.length);
        try { out.write(data); } catch (IOException ignored) {}
    }

    static byte[] readBytes(DataInputStream in) throws IOException {
        long len = unpackDD(in);
        if (len < 0 || len > 200L * 1024 * 1024) {
            throw new IOException("Invalid byte field length: " + len);
        }
        byte[] data = new byte[(int) len];
        in.readFully(data);
        return data;
    }

    static void writeCStr(ByteArrayOutputStream out, String s) {
        try {
            out.write(s.getBytes("UTF-8"));
            out.write(0);
        } catch (IOException ignored) {}
    }

    static String readCStr(DataInputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.readUnsignedByte()) != 0) {
            buf.write(b);
        }
        return buf.toString("UTF-8");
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
     * @param arch   0 = 32-bit, 1 = 64-bit
     * @param hashes one MD5 fingerprint per function
     */
    static byte[] buildPullMD(int arch, List<byte[]> hashes) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        packDD(out, arch);           // unk0 (architecture)
        packDD(out, 0);              // unk1: empty u32 array
        packDD(out, hashes.size());  // funcs array length
        for (byte[] hash : hashes) {
            packDD(out, 0);          // PullMetadataFunc.unk0
            writeBytes(out, hash);   // PullMetadataFunc.mb_hash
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
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload));

        long statusCount = unpackDD(in);
        long[] statuses = new long[(int) statusCount];
        for (int i = 0; i < statusCount; i++) {
            statuses[i] = unpackDD(in);
        }

        long funcCount = unpackDD(in);
        List<PulledFunction> found = new ArrayList<>((int) funcCount);
        for (int i = 0; i < funcCount; i++) {
            PulledFunction pf = new PulledFunction();
            pf.name       = readCStr(in);
            pf.length     = unpackDD(in);
            pf.metadata   = readBytes(in);
            pf.popularity = unpackDD(in);
            pf.found      = true;
            found.add(pf);
        }

        // Align results to query count
        List<PulledFunction> results = new ArrayList<>((int) statusCount);
        int foundIdx = 0;
        for (int i = 0; i < statusCount; i++) {
            if (statuses[i] == 0 && foundIdx < found.size()) {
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
            packDD(out, 0);                           // unk2
            writeBytes(out, fi.hash);                 // hash
        }
        packDD(out, 0);                               // unk1: empty u64 array
        return out.toByteArray();
    }

    /**
     * Parse RPC_PUSH_MD_RES payload.
     * Returns one status per pushed function: 0 = already existed, 1 = new.
     */
    static long[] parsePushMDResult(byte[] payload) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload));
        long count = unpackDD(in);
        long[] statuses = new long[(int) count];
        for (int i = 0; i < count; i++) {
            statuses[i] = unpackDD(in);
        }
        return statuses;
    }

    /** Parse RPC_FAIL payload into a human-readable message. */
    static String parseFailMessage(byte[] payload) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload));
            long code = unpackDD(in);
            String msg = readCStr(in);
            return "Error " + code + ": " + msg;
        } catch (IOException e) {
            return "Unknown error (could not parse FAIL payload)";
        }
    }
}
