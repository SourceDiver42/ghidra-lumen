package lumen.ida;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * A deserialized {@code argloc_t} — where IDA places one argument or return value.
 *
 * Only reachable under the {@code CM_CC_SPECIAL} family (IDA's {@code __usercall} /
 * {@code __userpurge}); every other convention leaves placement implicit. Register
 * numbers are processor-specific and mean nothing without the originating architecture.
 *
 * Ported from lumina_structs {@code tinfo.py}, whose author notes the complex forms are
 * reconstructed from reversed code and lightly tested. The short forms — a single
 * register, or stack offset zero — cover essentially all real Lumina data.
 */
public final class ArgLoc {

    /** One of the {@code TypeCodes.ALOC_*} kinds. */
    public int kind = TypeCodes.ALOC_NONE;

    /** ALOC_STACK: byte offset into the stack frame. */
    public long stackOffset;

    /** ALOC_REG1 / ALOC_REG2: primary register number. */
    public int reg1;
    /** ALOC_REG1: byte offset within the register. ALOC_REG2: the second register. */
    public int reg2OrOffset;

    /** ALOC_RREL: register-relative base register. */
    public int rrelReg;
    /** ALOC_RREL: offset from the register. */
    public long rrelOffset;

    /** ALOC_STATIC: absolute address. */
    public long staticEa;

    /** ALOC_DIST: the pieces this value is scattered across. */
    public List<Part> parts;

    /** One piece of a scattered (ALOC_DIST) argument. */
    public static final class Part {
        public ArgLoc loc;
        public int offset;
        public int size;
    }

    public boolean isNone() { return kind == TypeCodes.ALOC_NONE; }

    @Override
    public String toString() {
        switch (kind) {
            case TypeCodes.ALOC_STACK:  return "stack+" + stackOffset;
            case TypeCodes.ALOC_REG1:   return "reg" + reg1 + (reg2OrOffset != 0 ? "+" + reg2OrOffset : "");
            case TypeCodes.ALOC_REG2:   return "reg" + reg1 + ":reg" + reg2OrOffset;
            case TypeCodes.ALOC_RREL:   return "reg" + rrelReg + "[" + rrelOffset + "]";
            case TypeCodes.ALOC_STATIC: return "static@" + Long.toHexString(staticEa);
            case TypeCodes.ALOC_DIST:   return "scattered(" + (parts == null ? 0 : parts.size()) + ")";
            default:                    return "none";
        }
    }

    // -------------------------------------------------------------------------

    /**
     * Reads one {@code argloc_t}.
     *
     * A leading byte other than 0xFF selects a compact encoding; 0xFF introduces the long
     * form, whose kind is a {@code dt} value biased by one.
     */
    static ArgLoc read(IdaReader in) throws IOException {
        ArgLoc loc = new ArgLoc();

        int b = in.u8();
        if (b != 0xFF) {
            int val = (b & 0x7F) - 1;
            if ((b & 0x80) != 0) {
                if (b == 0x80) {
                    loc.kind = TypeCodes.ALOC_STACK;
                    loc.stackOffset = 0;
                } else {
                    loc.kind = TypeCodes.ALOC_REG2;
                    loc.reg1 = val;
                    loc.reg2OrOffset = in.u8() - 1;
                }
            } else {
                loc.kind = TypeCodes.ALOC_REG1;
                loc.reg1 = val;
                loc.reg2OrOffset = 0;
            }
            return loc;
        }

        int val = in.dt();
        if ((val & 0x40) != 0) {
            // Scattered: the low bits are a part count.
            int n = val & ~0x40;
            loc.kind = TypeCodes.ALOC_DIST;
            loc.parts = new ArrayList<>(n);
            for (int i = 0; i < n; i++) {
                Part p = new Part();
                p.loc = read(in);
                p.offset = in.dt();
                p.size = in.dt();
                loc.parts.add(p);
            }
            return loc;
        }

        int kind = val + 1;
        switch (kind) {
            case TypeCodes.ALOC_STACK:
                loc.kind = TypeCodes.ALOC_STACK;
                loc.stackOffset = readWide(in);
                break;
            case TypeCodes.ALOC_REG1:
                loc.kind = TypeCodes.ALOC_REG1;
                loc.reg1 = in.dt();
                loc.reg2OrOffset = in.dt();
                break;
            case TypeCodes.ALOC_REG2:
                loc.kind = TypeCodes.ALOC_REG2;
                loc.reg1 = in.dt();
                loc.reg2OrOffset = in.dt();
                break;
            case TypeCodes.ALOC_RREL:
                loc.kind = TypeCodes.ALOC_RREL;
                loc.rrelReg = in.dt();
                loc.rrelOffset = readWide(in);
                break;
            case TypeCodes.ALOC_STATIC:
                loc.kind = TypeCodes.ALOC_STATIC;
                loc.staticEa = readWide(in);
                break;
            default:
                // ALOC_NONE, ALOC_DIST (unreachable here) and ALOC_CUSTOM consume nothing
                // further; IDA's extract_argloc leaves the location unset in these cases.
                break;
        }
        return loc;
    }

    /**
     * A 64-bit quantity inside an argloc: two {@code de} halves, low first.
     * Note this is the type-string {@code de}, not the RPC {@code dq}.
     */
    private static long readWide(IdaReader in) throws IOException {
        long low = in.de();
        long high = in.de();
        return (low & 0xFFFFFFFFL) | (high << 32);
    }
}
