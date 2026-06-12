package lumen;

/** Result for a single function from a PULLMD_RES message. */
class PulledFunction {
    boolean found;      // true if server had a match (status == 0)
    String name;        // function name from server
    long length;        // function length in bytes as stored on server
    byte[] metadata;    // raw func_data payload (type info, comments, etc.)
    long popularity;    // server's popularity/score field
}
