package lumen.ida;

/**
 * Constants from IDA's {@code typeinf.hpp} governing the serialized {@code tinfo_t} format.
 *
 * <p>A {@code type_t} is a single byte split three ways:
 * <pre>
 *   bits 0-3  base type      (BT_*)
 *   bits 4-5  type flags     (BTMT_*, meaning depends on the base type)
 *   bits 6-7  modifiers      (BTM_CONST / BTM_VOLATILE)
 * </pre>
 *
 * <p>A {@code cm_t} (calling convention byte) is split differently:
 * <pre>
 *   bits 0-1  pointer size model (CM_*)
 *   bits 2-3  memory model       (CM_M_*)
 *   bits 4-7  calling convention (CM_CC_*)
 * </pre>
 *
 * <p>{@code BTMT_*} and {@code CM_CC_*} values here are stored <i>unshifted</i> — as the
 * small field value, not as the mask-aligned constant the IDA headers spell them with.
 */
public final class TypeCodes {

    private TypeCodes() {}

    // -------------------------------------------------------------------------
    // type_t decomposition
    // -------------------------------------------------------------------------

    public static final int TYPE_BASE_MASK  = 0x0F;
    public static final int TYPE_FLAGS_MASK = 0x30;
    public static final int TYPE_MODIF_MASK = 0xC0;

    public static int baseTypeOf(int typeByte)  { return typeByte & TYPE_BASE_MASK; }
    public static int flagsOf(int typeByte)     { return (typeByte >> 4) & 0x03; }
    public static int modifiersOf(int typeByte) { return (typeByte >> 6) & 0x03; }

    // Base types (low nibble)
    public static final int BT_UNK      = 0x00;
    public static final int BT_VOID     = 0x01;
    public static final int BT_INT8     = 0x02;
    public static final int BT_INT16    = 0x03;
    public static final int BT_INT32    = 0x04;
    public static final int BT_INT64    = 0x05;
    public static final int BT_INT128   = 0x06;
    public static final int BT_INT      = 0x07;
    public static final int BT_BOOL     = 0x08;
    public static final int BT_FLOAT    = 0x09;
    public static final int BT_PTR      = 0x0A;
    public static final int BT_ARRAY    = 0x0B;
    public static final int BT_FUNC     = 0x0C;
    public static final int BT_COMPLEX  = 0x0D;
    public static final int BT_BITFIELD = 0x0E;
    public static final int BT_RESERVED = 0x0F;

    // Modifiers (bits 6-7)
    public static final int BTM_NONE     = 0x00;
    public static final int BTM_CONST    = 0x01;
    public static final int BTM_VOLATILE = 0x02;

    // BTMT_* for void and unknown — the "size" hint
    public static final int BTMT_SIZE0   = 0x00;
    public static final int BTMT_SIZE12  = 0x01;
    public static final int BTMT_SIZE48  = 0x02;
    public static final int BTMT_SIZE128 = 0x03;

    // BTMT_* for the integer base types
    public static final int BTMT_UNKSIGN = 0x00;
    public static final int BTMT_SIGNED  = 0x01;
    public static final int BTMT_USIGNED = 0x02;
    public static final int BTMT_CHAR    = 0x03;

    // BTMT_* for BT_BOOL
    public static final int BTMT_DEFBOOL  = 0x00;
    public static final int BTMT_BOOL1    = 0x01;
    public static final int BTMT_BOOL2OR8 = 0x02;
    public static final int BTMT_BOOL4    = 0x03;

    // BTMT_* for BT_FLOAT
    public static final int BTMT_FLOAT   = 0x00;
    public static final int BTMT_DOUBLE  = 0x01;
    public static final int BTMT_LNGDBL  = 0x02;
    public static final int BTMT_SPECFLT = 0x03;

    // BTMT_* for BT_PTR
    public static final int BTMT_DEFPTR  = 0x00;
    public static final int BTMT_NEAR    = 0x01;
    public static final int BTMT_FAR     = 0x02;
    public static final int BTMT_CLOSURE = 0x03;

    // BTMT_* for BT_ARRAY
    public static final int BTMT_NONBASED = 0x01;
    public static final int BTMT_ARRESERV = 0x02;

    // BTMT_* for BT_FUNC
    public static final int BTMT_DEFCALL  = 0x00;
    public static final int BTMT_NEARCALL = 0x01;
    public static final int BTMT_FARCALL  = 0x02;
    public static final int BTMT_INTCALL  = 0x03;

    // BTMT_* for BT_COMPLEX
    public static final int BTMT_STRUCT  = 0x00;
    public static final int BTMT_UNION   = 0x01;
    public static final int BTMT_ENUM    = 0x02;
    public static final int BTMT_TYPEDEF = 0x03;

    // BTMT_* for BT_BITFIELD — the storage width
    public static final int BTMT_BFLDI8  = 0x00;
    public static final int BTMT_BFLDI16 = 0x01;
    public static final int BTMT_BFLDI32 = 0x02;
    public static final int BTMT_BFLDI64 = 0x03;

    // -------------------------------------------------------------------------
    // cm_t decomposition
    // -------------------------------------------------------------------------

    public static int ccOf(int cmByte)      { return (cmByte >> 4) & 0x0F; }
    public static int modelOf(int cmByte)   { return (cmByte >> 2) & 0x03; }
    public static int ptrSizeOf(int cmByte) { return cmByte & 0x03; }

    public static final int CM_CC_INVALID  = 0x0;
    public static final int CM_CC_UNKNOWN  = 0x1;
    public static final int CM_CC_VOIDARG  = 0x2;
    public static final int CM_CC_CDECL    = 0x3;
    public static final int CM_CC_ELLIPSIS = 0x4;
    public static final int CM_CC_STDCALL  = 0x5;
    public static final int CM_CC_PASCAL   = 0x6;
    public static final int CM_CC_FASTCALL = 0x7;
    public static final int CM_CC_THISCALL = 0x8;
    public static final int CM_CC_MANUAL   = 0x9;
    /** Not a convention: marks a {@code __spoil} record that prefixes the real cm_t. */
    public static final int CM_CC_SPOILED  = 0xA;
    public static final int CM_CC_RESERVE4 = 0xB;
    public static final int CM_CC_RESERVE3 = 0xC;
    public static final int CM_CC_SPECIALE = 0xD;
    public static final int CM_CC_SPECIALP = 0xE;
    public static final int CM_CC_SPECIAL  = 0xF;

    /** The three {@code __usercall}-family conventions that carry explicit arg locations. */
    public static boolean isSpecialCc(int cc) {
        return cc == CM_CC_SPECIAL || cc == CM_CC_SPECIALP || cc == CM_CC_SPECIALE;
    }

    /** Conventions where an empty argument list means "ellipsis" rather than "unknown". */
    public static boolean isEllipsisCc(int cc) {
        return cc == CM_CC_ELLIPSIS || cc == CM_CC_SPECIALE;
    }

    // -------------------------------------------------------------------------
    // Function attributes
    // -------------------------------------------------------------------------

    /** In a CM_CC_SPOILED record, this reg count means a function attribute byte follows. */
    public static final int BFA_FUNC_MARKER = 0x0F;

    public static final int BFA_NORET           = 0x01;
    public static final int BFA_PURE            = 0x02;
    public static final int BFA_HIGH            = 0x04;
    public static final int BFA_STATIC          = 0x08;
    public static final int BFA_VIRTUAL         = 0x10;
    public static final int BFA_FUNC_EXT_FORMAT = 0x80;

    // funcarg_t::flags
    public static final int FAI_HIDDEN = 0x0001;
    public static final int FAI_RETPTR = 0x0002;
    public static final int FAI_STRUCT = 0x0004;
    public static final int FAI_ARRAY  = 0x0008;

    // func_type_data_t::flags
    public static final int FTI_SPOILED = 0x0001;
    public static final int FTI_NORET   = 0x0002;
    public static final int FTI_PURE    = 0x0004;
    public static final int FTI_HIGH    = 0x0008;
    public static final int FTI_STATIC  = 0x0010;
    public static final int FTI_VIRTUAL = 0x0020;

    // -------------------------------------------------------------------------
    // Type attribute headers
    // -------------------------------------------------------------------------

    public static final int TAH_BYTE      = 0xFE;
    public static final int FAH_BYTE      = 0xFF;
    public static final int RESERVED_BYTE = 0xFF;
    public static final int TAH_HASATTRS  = 0x0010;

    // Enum type attributes, needed because TAENUM_64BIT changes how deltas are read
    public static final int TAENUM_64BIT    = 0x0020;
    public static final int TAENUM_UNSIGNED = 0x0040;
    public static final int TAENUM_SIGNED   = 0x0080;

    // Pointer type attributes
    public static final int TAPTR_PTR32    = 0x0020;
    public static final int TAPTR_PTR64    = 0x0040;
    public static final int TAPTR_RESTRICT = 0x0060;
    public static final int TAPTR_SHIFTED  = 0x0080;

    // Struct/union type attributes
    public static final int TAUDT_MSSTRUCT  = 0x0020;
    public static final int TAUDT_UNALIGNED = 0x0040;
    public static final int TAUDT_CPPOBJ    = 0x0080;
    public static final int TAUDT_VFTABLE   = 0x0100;

    // -------------------------------------------------------------------------
    // bte_t (enum descriptor byte)
    // -------------------------------------------------------------------------

    public static final int BTE_SIZE_MASK = 0x07;
    /** Must be zero — this is what distinguishes a bte_t from a tah byte. */
    public static final int BTE_RESERVED  = 0x08;
    public static final int BTE_BITFIELD  = 0x10;
    public static final int BTE_OUT_MASK  = 0x60;
    /** Must be set. */
    public static final int BTE_ALWAYS    = 0x80;

    // argloc_t kinds
    public static final int ALOC_NONE   = 0;
    public static final int ALOC_STACK  = 1;
    public static final int ALOC_DIST   = 2;
    public static final int ALOC_REG1   = 3;
    public static final int ALOC_REG2   = 4;
    public static final int ALOC_RREL   = 5;
    public static final int ALOC_STATIC = 6;
    public static final int ALOC_CUSTOM = 7;

    /** Marks a struct/union whose real member count follows as a {@code de}. */
    public static final int HIGH_MEMBER_COUNT_MARKER = 0x7FFE;

    public static String baseTypeName(int bt) {
        switch (bt) {
            case BT_UNK:      return "BT_UNK";
            case BT_VOID:     return "BT_VOID";
            case BT_INT8:     return "BT_INT8";
            case BT_INT16:    return "BT_INT16";
            case BT_INT32:    return "BT_INT32";
            case BT_INT64:    return "BT_INT64";
            case BT_INT128:   return "BT_INT128";
            case BT_INT:      return "BT_INT";
            case BT_BOOL:     return "BT_BOOL";
            case BT_FLOAT:    return "BT_FLOAT";
            case BT_PTR:      return "BT_PTR";
            case BT_ARRAY:    return "BT_ARRAY";
            case BT_FUNC:     return "BT_FUNC";
            case BT_COMPLEX:  return "BT_COMPLEX";
            case BT_BITFIELD: return "BT_BITFIELD";
            default:          return "BT_RESERVED";
        }
    }

    public static String ccName(int cc) {
        switch (cc) {
            case CM_CC_INVALID:  return "CM_CC_INVALID";
            case CM_CC_UNKNOWN:  return "CM_CC_UNKNOWN";
            case CM_CC_VOIDARG:  return "CM_CC_VOIDARG";
            case CM_CC_CDECL:    return "CM_CC_CDECL";
            case CM_CC_ELLIPSIS: return "CM_CC_ELLIPSIS";
            case CM_CC_STDCALL:  return "CM_CC_STDCALL";
            case CM_CC_PASCAL:   return "CM_CC_PASCAL";
            case CM_CC_FASTCALL: return "CM_CC_FASTCALL";
            case CM_CC_THISCALL: return "CM_CC_THISCALL";
            case CM_CC_MANUAL:   return "CM_CC_MANUAL";
            case CM_CC_SPOILED:  return "CM_CC_SPOILED";
            case CM_CC_SPECIALE: return "CM_CC_SPECIALE";
            case CM_CC_SPECIALP: return "CM_CC_SPECIALP";
            case CM_CC_SPECIAL:  return "CM_CC_SPECIAL";
            default:             return "CM_CC_RESERVE" + cc;
        }
    }
}
