package lumen.ida;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A deserialized IDA {@code tinfo_t}.
 *
 * The shape mirrors the wire format rather than Ghidra's type model: {@link #baseType},
 * {@link #flags} and {@link #modifiers} are the three fields of the leading {@code type_t}
 * byte, and exactly one of the payload fields is populated according to the base type.
 * Translation into Ghidra happens in {@code lumen.translate}, deliberately kept out of here
 * so the parser can be tested without a Program.
 *
 * @see TInfoParser
 */
public final class TInfo {

    /** BT_* — see {@link TypeCodes}. */
    public int baseType;
    /** BTMT_* for this base type, as a 0-3 field value. */
    public int flags;
    /** BTM_CONST / BTM_VOLATILE. */
    public int modifiers;

    /** Type attributes from a tah/sdacl header, or null when absent. */
    public TypeAttr attr;

    // Exactly one of the following is non-null, keyed by baseType.
    public PtrData      ptr;
    public ArrayData    array;
    public FuncData     func;
    public TypedefRef   typedefRef;
    public UdtData      udt;
    public EnumData     enumData;
    public BitfieldData bitfield;

    /**
     * Trailing bytes the parser did not understand. Non-empty only for BT_RESERVED or a
     * base type this port does not yet handle; a caller applying a type should treat a
     * non-empty value as a reason not to trust the result.
     */
    public byte[] unparsed = new byte[0];

    public boolean isConst()    { return (modifiers & TypeCodes.BTM_CONST) != 0; }
    public boolean isVolatile() { return (modifiers & TypeCodes.BTM_VOLATILE) != 0; }

    public boolean isVoid() { return baseType == TypeCodes.BT_VOID; }

    /** True when this is a complex type referenced by name only — the common Lumina case. */
    public boolean isTypedefRef() {
        return baseType == TypeCodes.BT_COMPLEX && flags == TypeCodes.BTMT_TYPEDEF;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder(TypeCodes.baseTypeName(baseType));
        if (flags != 0) {
            sb.append("/f").append(flags);
        }
        if (isConst())    sb.append(" const");
        if (isVolatile()) sb.append(" volatile");
        if (typedefRef != null) sb.append(" \"").append(typedefRef.name).append('"');
        if (ptr   != null) sb.append(" -> ").append(ptr.target);
        if (array != null) sb.append('[').append(array.numElements).append("] of ").append(array.element);
        if (func  != null) sb.append(' ').append(func);
        return sb.toString();
    }

    // -------------------------------------------------------------------------

    /** A tah/sdacl type-attribute header. */
    public static final class TypeAttr {
        public long value;
        public final List<Attribute> attributes = new ArrayList<>();

        public boolean has(int flag) { return (value & flag) != 0; }

        @Override
        public String toString() { return "attr(0x" + Long.toHexString(value) + ")"; }
    }

    /** One extended attribute: a name and an opaque value blob. */
    public static final class Attribute {
        public String name;
        public byte[] data;
    }

    public static final class PtrData {
        public TInfo target;
        /**
         * Explicit pointer width in bytes, or 0 when the pointer follows the
         * architecture default. Only present for closure pointers.
         */
        public int ptrSize;
        /** Non-null for a based pointer: the type the pointer is based on. */
        public TInfo closure;
    }

    public static final class ArrayData {
        public TInfo element;
        public long numElements;
        /** IDA's array base index. Ghidra has no equivalent; non-zero is worth logging. */
        public long base;
    }

    public static final class FuncData {
        /** The raw cm_t byte. */
        public int cm;
        /** CM_CC_* nibble. */
        public int cc;
        public TInfo returnType;
        public final List<FuncArg> args = new ArrayList<>();
        /**
         * True when the argument list is genuinely unknown — IDA writes a zero-length
         * list under a non-ellipsis convention. Distinct from an empty (void) list.
         */
        public boolean argsUnknown;
        public boolean varArgs;
        /** Return value location; only present for the CM_CC_SPECIAL family. */
        public ArgLoc returnLoc;
        public SpoiledInfo spoiled;

        @Override
        public String toString() {
            return TypeCodes.ccName(cc) + " args=" + (argsUnknown ? "?" : args.size())
                + (varArgs ? "+..." : "");
        }
    }

    public static final class FuncArg {
        public TInfo type;
        public ArgLoc loc;
        /** FAI_* bits, or 0. */
        public long flags;
        /**
         * Argument name. Not carried by the type string itself — the Lumina metadata
         * chunk supplies these separately and {@code MetadataParser} fills them in.
         */
        public String name;

        public boolean isHidden() { return (flags & TypeCodes.FAI_HIDDEN) != 0; }
        public boolean isRetPtr() { return (flags & TypeCodes.FAI_RETPTR) != 0; }
    }

    /** The {@code __spoil} prefix record: registers clobbered by the call. */
    public static final class SpoiledInfo {
        /** BFA_* byte, or -1 when absent. */
        public int bfa = -1;
        /** FTI_* flags, or -1 when absent. */
        public long ftiFlags = -1;
        public final List<SpoiledReg> regs = new ArrayList<>();

        public boolean isNoReturn() {
            return (bfa >= 0 && (bfa & TypeCodes.BFA_NORET) != 0)
                || (ftiFlags >= 0 && (ftiFlags & TypeCodes.FTI_NORET) != 0);
        }
    }

    public static final class SpoiledReg {
        public int reg;
        public int size;
    }

    /** A complex type referenced by name (BTMT_TYPEDEF), or a forward declaration. */
    public static final class TypedefRef {
        public String name;
        /**
         * True when {@link #name} was serialized as an ordinal ({@code '#'} + de) rather
         * than a literal name. Lumina calls {@code replace_ordinal_typerefs} before
         * serializing, so this should not occur in Lumina data — if it does, the name is
         * meaningless outside the originating IDB.
         */
        public boolean isOrdinal;
    }

    /** A struct or union with an inline body. Not transmitted by Lumina. */
    public static final class UdtData {
        public boolean union;
        /** Explicit alignment in bytes, or -1 for the processor default. */
        public int align = -1;
        public final List<UdtMember> members = new ArrayList<>();
    }

    public static final class UdtMember {
        public TInfo type;
        public TypeAttr attr;
        public String name;
    }

    /** An enum with an inline body. Not transmitted by Lumina. */
    public static final class EnumData {
        /** Storage width in bytes, or -1 for the compiler default. */
        public int width = -1;
        public boolean bitfield;
        public int outputStyle;
        /** Member values as successive deltas, already accumulated into absolute values. */
        public List<Long> values = Collections.emptyList();
    }

    public static final class BitfieldData {
        public int bitSize;
        public boolean unsigned;
    }
}
