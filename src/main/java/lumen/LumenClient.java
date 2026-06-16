package lumen;

import javax.net.ssl.*;
import java.io.*;
import java.net.Socket;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;

/**
 * TCP/TLS client for the Lumen/Lumina protocol.
 *
 * Lifecycle: connect() → pull/push → disconnect().
 * disconnect() is idempotent and safe to call from a finally block.
 */
class LumenClient {

    private final String host;
    private final int port;
    private final boolean useTls;
    private final boolean trustAllCerts;
    private final String username;
    private final String password;

    private Socket socket;
    private InputStream in;
    private OutputStream out;

    LumenClient(String host, int port, boolean useTls, boolean trustAllCerts,
                String username, String password) {
        this.host = host;
        this.port = port;
        this.useTls = useTls;
        this.trustAllCerts = trustAllCerts;
        this.username = username;
        this.password = password;
    }

    /** Establish the connection and complete the HELO handshake. */
    void connect() throws Exception {
        socket = buildSocket();
        socket.setSoTimeout(30_000);
        in  = socket.getInputStream();
        out = socket.getOutputStream();

        // Send HELO
        byte[] heloPayload = LumenProtocol.buildHelo(username, password);
        LumenProtocol.writeFrame(out, LumenProtocol.RPC_HELO, heloPayload);

        // Expect OK or HELLO_RES (protocol v5+)
        byte[] response = LumenProtocol.readFrame(in);
        byte opcode = response[0];
        if (opcode == LumenProtocol.RPC_FAIL) {
            String msg = LumenProtocol.parseFailMessage(Arrays.copyOfRange(response, 1, response.length));
            throw new IOException("Server rejected connection: " + msg);
        }
        if (opcode != LumenProtocol.RPC_OK && opcode != LumenProtocol.RPC_HELLO_RES) {
            throw new IOException("Unexpected response to HELO: 0x" + Integer.toHexString(opcode & 0xFF));
        }
    }

    /**
     * Pull function metadata for the given list of functions.
     *
     * @param arch  0 = 32-bit, 1 = 64-bit
     * @param infos one entry per function; the order is preserved in the result
     * @return list aligned with infos; check PulledFunction.found for each entry
     */
    List<PulledFunction> pullFunctions(int arch, List<FunctionInfo> infos) throws Exception {
        List<byte[]> hashes = new java.util.ArrayList<>(infos.size());
        for (FunctionInfo fi : infos) hashes.add(fi.hash);

        byte[] payload = LumenProtocol.buildPullMD(arch, hashes);
        LumenProtocol.writeFrame(out, LumenProtocol.RPC_PULL_MD, payload);

        byte[] response = LumenProtocol.readFrame(in);
        if (response[0] == LumenProtocol.RPC_FAIL) {
            throw new IOException("Pull failed: " +
                LumenProtocol.parseFailMessage(Arrays.copyOfRange(response, 1, response.length)));
        }
        if (response[0] != LumenProtocol.RPC_PULL_MD_RES) {
            throw new IOException("Unexpected pull response: 0x" +
                Integer.toHexString(response[0] & 0xFF));
        }
        return LumenProtocol.parsePullMDResult(Arrays.copyOfRange(response, 1, response.length));
    }

    /**
     * Push function metadata to the server.
     *
     * @return status per function — 0 = already on server, 1 = newly uploaded
     */
    long[] pushFunctions(List<FunctionInfo> infos, String idbPath, String filePath,
                          byte[] md5, String hostname) throws Exception {
        byte[] payload = LumenProtocol.buildPushMD(idbPath, filePath, md5, hostname, infos);
        LumenProtocol.writeFrame(out, LumenProtocol.RPC_PUSH_MD, payload);

        byte[] response = LumenProtocol.readFrame(in);
        if (response[0] == LumenProtocol.RPC_FAIL) {
            throw new IOException("Push failed: " +
                LumenProtocol.parseFailMessage(Arrays.copyOfRange(response, 1, response.length)));
        }
        if (response[0] != LumenProtocol.RPC_PUSH_MD_RES) {
            throw new IOException("Unexpected push response: 0x" +
                Integer.toHexString(response[0] & 0xFF));
        }
        return LumenProtocol.parsePushMDResult(Arrays.copyOfRange(response, 1, response.length));
    }

    /** Close the connection. Safe to call multiple times. */
    void disconnect() {
        try {
            if (socket != null && !socket.isClosed()) socket.close();
        } catch (IOException ignored) {}
        socket = null;
        in = null;
        out = null;
    }

    // -------------------------------------------------------------------------

    private Socket buildSocket() throws Exception {
        if (!useTls) {
            return new Socket(host, port);
        }

        SSLContext ctx;
        if (trustAllCerts) {
            ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[]{new TrustAllX509Manager()}, new SecureRandom());
        } else {
            ctx = SSLContext.getDefault();
        }

        SSLSocketFactory factory = ctx.getSocketFactory();
        SSLSocket sslSocket = (SSLSocket) factory.createSocket(host, port);
        // Disable hostname verification for self-signed server certs
        if (trustAllCerts) {
            ((SSLSocket) sslSocket).setSSLParameters(buildNoHostnameVerifyParams(sslSocket));
        }
        sslSocket.startHandshake();
        return sslSocket;
    }

    private SSLParameters buildNoHostnameVerifyParams(SSLSocket socket) {
        SSLParameters params = socket.getSSLParameters();
        params.setEndpointIdentificationAlgorithm(null);
        return params;
    }

    private static final class TrustAllX509Manager implements X509TrustManager {
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        public void checkClientTrusted(X509Certificate[] c, String a) {}
        public void checkServerTrusted(X509Certificate[] c, String a) {}
    }
}
