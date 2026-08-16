package lumen.translate;

import ghidra.app.services.DataTypeManagerService;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Program;
import ghidra.util.InvalidNameException;

import lumen.ida.TInfo;
import lumen.ida.TypeCodes;

import java.util.ArrayList;
import java.util.List;

import static lumen.ida.TypeCodes.*;

/**
 * Translates a deserialized IDA {@link TInfo} into a Ghidra {@link DataType}.
 *
 * <p><b>The structural problem.</b> IDA's {@code calc_func_metadata} calls
 * {@code replace_ordinal_typerefs} before serializing, so struct, union and enum
 * <i>bodies</i> never travel over Lumina — only their names. A pulled prototype saying
 * {@code int foo(FILE *stream)} carries no definition of {@code FILE}. So the interesting
 * work here is not the primitive mapping, it is deciding what to do about a name we have
 * no definition for. In order:
 * <ol>
 * <li>look it up in the program's own type manager;</li>
 * <li>look it up in every open data type archive, when a
 *     {@link DataTypeManagerService} is available;</li>
 * <li>failing both, synthesise a typedef to {@code undefined<N>} under
 *     {@link #LUMINA_CATEGORY} so the signature still applies at the right width, and the
 *     user can fill in the real definition later.</li>
 * </ol>
 * Placeholders created by step 3 are upgraded in place if a later pull supplies a size for
 * a name we previously had none for.
 *
 * <p>Returned types are unresolved — the caller resolves them into the program's type
 * manager inside its own transaction, so that one transaction covers a whole pull.
 */
public final class TypeTranslator {

    /** Where synthesised placeholders for unknown IDA type names live. */
    public static final CategoryPath LUMINA_CATEGORY = new CategoryPath("/lumina");

    /** Bounds recursion on a hostile or corrupt type string. */
    private static final int MAX_DEPTH = 32;

    private final Program program;
    private final DataTypeManager dtm;
    private final DataTypeManagerService service;
    private final DataOrganization dataOrg;
    private final List<String> warnings = new ArrayList<>();

    /**
     * @param program the program the types will be applied to
     * @param service optional; when null only the program's own types are searched, which
     *                is the correct behaviour headless
     */
    public TypeTranslator(Program program, DataTypeManagerService service) {
        this.program = program;
        this.dtm = program.getDataTypeManager();
        this.service = service;
        this.dataOrg = dtm.getDataOrganization();
    }

    /** Non-fatal problems encountered during translation, for reporting to the user. */
    public List<String> getWarnings() {
        return warnings;
    }

    public void clearWarnings() {
        warnings.clear();
    }

    /**
     * Translates one type.
     *
     * @param nbytes the width IDA reported for this type, or 0 if unknown. Used only to
     *               size a placeholder for an unresolvable name — typedefs frequently
     *               arrive with no width of their own.
     */
    public DataType translate(TInfo t, int nbytes) {
        return translate(t, nbytes, 0);
    }

    public DataType translate(TInfo t) {
        return translate(t, 0, 0);
    }

    private DataType translate(TInfo t, int nbytes, int depth) {
        if (t == null) {
            return DataType.DEFAULT;
        }
        if (depth > MAX_DEPTH) {
            warnings.add("Type nesting deeper than " + MAX_DEPTH + " levels; truncated");
            return DataType.DEFAULT;
        }

        switch (t.baseType) {
            case BT_UNK:      return unknownOfFlagSize(t.flags, nbytes);
            case BT_VOID:     return voidOrSized(t.flags, nbytes);
            case BT_INT8:     return integer(1, t.flags);
            case BT_INT16:    return integer(2, t.flags);
            case BT_INT32:    return integer(4, t.flags);
            case BT_INT64:    return integer(8, t.flags);
            case BT_INT128:   return integer(16, t.flags);
            case BT_INT:      return integer(dataOrg.getIntegerSize(), t.flags);
            case BT_BOOL:     return bool(t.flags);
            case BT_FLOAT:    return floating(t.flags);
            case BT_PTR:      return pointer(t, depth);
            case BT_ARRAY:    return array(t, depth);
            case BT_FUNC:     return functionPointerTarget(t, depth);
            case BT_COMPLEX:  return complex(t, nbytes);
            case BT_BITFIELD: return bitfield(t);
            default:
                warnings.add("Unsupported IDA base type " + TypeCodes.baseTypeName(t.baseType));
                return DataType.DEFAULT;
        }
    }

    // -------------------------------------------------------------------------
    // Primitives
    // -------------------------------------------------------------------------

    private DataType integer(int size, int flags) {
        if (size == 1 && flags == BTMT_CHAR) {
            return CharDataType.dataType;
        }
        // IDA's "unknown signedness" follows C, where the bare types are signed.
        DataType dt = (flags == BTMT_USIGNED)
            ? AbstractIntegerDataType.getUnsignedDataType(size, dtm)
            : AbstractIntegerDataType.getSignedDataType(size, dtm);
        return dt != null ? dt : Undefined.getUndefinedDataType(clampUndefined(size));
    }

    private DataType bool(int flags) {
        switch (flags) {
            case BTMT_DEFBOOL:
            case BTMT_BOOL1:
                return BooleanDataType.dataType;
            case BTMT_BOOL4:
                return AbstractIntegerDataType.getUnsignedDataType(4, dtm);
            case BTMT_BOOL2OR8:
                // "2 bytes if sizeof(int) <= 2, else 8" per typeinf.hpp.
                return AbstractIntegerDataType.getUnsignedDataType(
                    dataOrg.getIntegerSize() <= 2 ? 2 : 8, dtm);
            default:
                return BooleanDataType.dataType;
        }
    }

    private DataType floating(int flags) {
        switch (flags) {
            case BTMT_FLOAT:  return FloatDataType.dataType;
            case BTMT_DOUBLE: return DoubleDataType.dataType;
            case BTMT_LNGDBL: return LongDoubleDataType.dataType;
            case BTMT_SPECFLT:
                // Meaning depends on the processor's use_tbyte() setting; IDA uses it for
                // the "other" float width. Two bytes is the common reading.
                return Float2DataType.dataType;
            default:
                return FloatDataType.dataType;
        }
    }

    /**
     * BT_VOID normally means void, but the size flags repurpose it as a sized unknown:
     * {@code BTMT_SIZE12} is one byte, {@code BTMT_SIZE48} four, {@code BTMT_SIZE128}
     * sixteen.
     */
    private DataType voidOrSized(int flags, int nbytes) {
        switch (flags) {
            case BTMT_SIZE0:   return VoidDataType.dataType;
            case BTMT_SIZE12:  return Undefined.getUndefinedDataType(1);
            case BTMT_SIZE48:  return Undefined.getUndefinedDataType(4);
            case BTMT_SIZE128: return sizedUndefined(16, nbytes);
            default:           return VoidDataType.dataType;
        }
    }

    /** BT_UNK uses the same flags for the doubled sizes: 2, 8, and unknown. */
    private DataType unknownOfFlagSize(int flags, int nbytes) {
        switch (flags) {
            case BTMT_SIZE12: return Undefined.getUndefinedDataType(2);
            case BTMT_SIZE48: return Undefined.getUndefinedDataType(8);
            default:          return nbytes > 0 ? sizedUndefined(nbytes, 0) : DataType.DEFAULT;
        }
    }

    // -------------------------------------------------------------------------
    // Composites
    // -------------------------------------------------------------------------

    private DataType pointer(TInfo t, int depth) {
        DataType target = translate(t.ptr != null ? t.ptr.target : null, 0, depth + 1);
        int size = (t.ptr != null) ? t.ptr.ptrSize : 0;
        // A zero or nonsensical width means "whatever this architecture uses".
        if (size > 0 && size <= 8) {
            return dtm.getPointer(target, size);
        }
        return dtm.getPointer(target);
    }

    private DataType array(TInfo t, int depth) {
        TInfo.ArrayData arr = t.array;
        if (arr == null) {
            return DataType.DEFAULT;
        }
        if (arr.base != 0) {
            // Ghidra arrays always start at index 0.
            warnings.add("Array with non-zero IDA base index " + arr.base + "; base ignored");
        }
        DataType element = translate(arr.element, 0, depth + 1);
        int elementLength = element.getLength();
        if (elementLength <= 0) {
            warnings.add("Array of unsized type " + element.getDisplayName() + "; using undefined1");
            element = DataType.DEFAULT;
            elementLength = 1;
        }
        if (arr.numElements <= 0 || arr.numElements > Integer.MAX_VALUE) {
            // IDA writes zero for an array of unknown length; Ghidra has no such thing, so
            // degrade to a pointer-like single element rather than failing the signature.
            warnings.add("Array of unknown or implausible length " + arr.numElements
                + "; treating as a single element");
            return element;
        }
        return new ArrayDataType(element, (int) arr.numElements, elementLength, dtm);
    }

    /**
     * A {@code BT_FUNC} reached through {@link #translate} is a function pointer's target,
     * so it becomes a {@link FunctionDefinitionDataType}. A function's own top-level
     * prototype is <i>not</i> routed through here — {@code MetadataApplier} applies it
     * directly to the {@code Function} so that storage, auto-parameters and varargs are
     * handled by Ghidra rather than approximated.
     */
    private DataType functionPointerTarget(TInfo t, int depth) {
        TInfo.FuncData fn = t.func;
        if (fn == null) {
            return DataType.DEFAULT;
        }
        FunctionDefinitionDataType def = new FunctionDefinitionDataType("lumina_func", dtm);
        def.setReturnType(translate(fn.returnType, 0, depth + 1));

        List<ParameterDefinition> params = new ArrayList<>();
        for (TInfo.FuncArg arg : fn.args) {
            String name = (arg.name != null && !arg.name.isEmpty()) ? arg.name : "";
            params.add(new ParameterDefinitionImpl(name, translate(arg.type, 0, depth + 1), null));
        }
        def.setArguments(params.toArray(new ParameterDefinition[0]));
        def.setVarArgs(fn.varArgs);

        String cc = CallingConventions.toGhidra(fn.cc, program);
        if (cc != null) {
            try {
                def.setCallingConvention(cc);
            } catch (ghidra.util.exception.InvalidInputException e) {
                warnings.add("Function pointer convention " + cc + " rejected: " + e.getMessage());
            }
        }
        if (fn.spoiled != null && fn.spoiled.isNoReturn()) {
            def.setNoReturn(true);
        }

        // Name it after its own prototype, so two distinct signatures do not collide in
        // the type manager and one identical signature is reused.
        try {
            def.setName(sanitize(def.getPrototypeString()));
        } catch (InvalidNameException e) {
            // Keep the default name; it will just get a .conflict suffix if it clashes.
        }
        def.setCategoryPath(LUMINA_CATEGORY);
        return def;
    }

    private DataType complex(TInfo t, int nbytes) {
        if (t.typedefRef != null) {
            return namedType(t.typedefRef, nbytes);
        }
        // An inline struct/union/enum body. Lumina never sends these, so reaching this
        // means the type string came from somewhere else. Rather than half-build a
        // composite whose field names we do not have, fall back to a sized placeholder.
        warnings.add("Inline composite body is not supported; substituting undefined"
            + (nbytes > 0 ? nbytes : 1));
        return sizedUndefined(nbytes > 0 ? nbytes : 1, 0);
    }

    /**
     * Resolves a complex type referenced by name, synthesising a placeholder if it is not
     * defined anywhere we can see.
     */
    private DataType namedType(TInfo.TypedefRef ref, int nbytes) {
        String name = ref.name;
        if (name == null || name.isEmpty()) {
            return sizedUndefined(nbytes > 0 ? nbytes : 1, 0);
        }
        if (ref.isOrdinal) {
            // An ordinal is an index into the originating IDB's local type library and is
            // meaningless here. Lumina is supposed to replace these before serializing.
            warnings.add("Type referenced by IDB ordinal " + name + "; cannot resolve");
            return sizedUndefined(nbytes > 0 ? nbytes : 1, 0);
        }

        DataType found = findExisting(name);
        if (found != null) {
            maybeUpgradePlaceholder(found, name, nbytes);
            return found;
        }
        return placeholder(name, nbytes);
    }

    /** Searches the program's types first, then every open archive. */
    private DataType findExisting(String name) {
        List<DataType> hits = new ArrayList<>();
        dtm.findDataTypes(name, hits);
        if (!hits.isEmpty()) {
            return hits.get(0);
        }
        if (service != null) {
            for (DataTypeManager other : service.getDataTypeManagers()) {
                if (other == dtm) {
                    continue;
                }
                hits.clear();
                other.findDataTypes(name, hits);
                if (!hits.isEmpty()) {
                    return hits.get(0);
                }
            }
        }
        return null;
    }

    /**
     * If we previously created a zero-information placeholder for this name and IDA has now
     * told us how wide it is, widen the placeholder rather than leaving it wrong.
     */
    private void maybeUpgradePlaceholder(DataType existing, String name, int nbytes) {
        if (nbytes <= 0 || !(existing instanceof TypeDef)) {
            return;
        }
        TypeDef td = (TypeDef) existing;
        if (!LUMINA_CATEGORY.equals(existing.getCategoryPath())) {
            return;  // a real type from an archive; do not touch it
        }
        if (!Undefined.isUndefined(td.getBaseDataType()) || td.getLength() == nbytes) {
            return;
        }
        try {
            existing.replaceWith(new TypedefDataType(LUMINA_CATEGORY, name,
                sizedUndefined(nbytes, 0), dtm));
        } catch (UnsupportedOperationException e) {
            warnings.add("Could not resize placeholder for " + name);
        }
    }

    private DataType placeholder(String name, int nbytes) {
        int size = nbytes > 0 ? nbytes : 1;
        warnings.add("Unknown IDA type \"" + name + "\"; created "
            + LUMINA_CATEGORY.getPath() + "/" + name + " as undefined" + size);
        return new TypedefDataType(LUMINA_CATEGORY, name, sizedUndefined(size, 0), dtm);
    }

    /**
     * IDA bitfields only ever appear as struct members, and Ghidra's
     * {@code BitFieldDataType} can only be constructed through
     * {@code Composite.addBitField}. Outside a composite the best we can do is the storage
     * type, which is what the width means anyway.
     */
    private DataType bitfield(TInfo t) {
        int size = 1 << t.flags;  // BTMT_BFLDI8/16/32/64 -> 1, 2, 4, 8
        boolean unsigned = t.bitfield != null && t.bitfield.unsigned;
        warnings.add("Bitfield outside a composite; using its " + size + "-byte storage type");
        return unsigned
            ? AbstractIntegerDataType.getUnsignedDataType(size, dtm)
            : AbstractIntegerDataType.getSignedDataType(size, dtm);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * An undefined type of the given width. Ghidra only has undefined1..8, so anything
     * wider becomes an array of undefined1 to keep the total size correct.
     */
    private DataType sizedUndefined(int size, int fallback) {
        int n = size > 0 ? size : (fallback > 0 ? fallback : 1);
        if (n <= 8) {
            return Undefined.getUndefinedDataType(n);
        }
        return new ArrayDataType(Undefined.getUndefinedDataType(1), n, 1, dtm);
    }

    private static int clampUndefined(int size) {
        return Math.max(1, Math.min(8, size));
    }

    /** Trims a prototype string down to something usable as a type name. */
    private static String sanitize(String s) {
        String cleaned = s.replace(' ', '_').replace('*', 'p')
            .replace('(', '_').replace(')', '_').replace(',', '_');
        return cleaned.length() > 200 ? cleaned.substring(0, 200) : cleaned;
    }
}
