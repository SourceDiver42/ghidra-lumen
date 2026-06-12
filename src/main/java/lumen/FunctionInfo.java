package lumen;

import ghidra.program.model.address.Address;

/** Holds data about a local function needed for Lumen push/pull operations. */
class FunctionInfo {
    final Address address;
    final String name;
    final long length;   // byte count of function body
    final byte[] hash;   // MD5 fingerprint of function bytes
    byte[] metadata;     // serialized func_data payload (may be null/empty)

    FunctionInfo(Address address, String name, long length, byte[] hash) {
        this.address = address;
        this.name = name;
        this.length = length;
        this.hash = hash;
        this.metadata = new byte[0];
    }
}
