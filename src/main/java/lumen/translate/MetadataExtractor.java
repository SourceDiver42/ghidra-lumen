package lumen.translate;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;

import lumen.ida.FuncMetadata;
import lumen.ida.TInfo;
import lumen.ida.TInfoWriter;
import lumen.ida.TypeCodes;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Reads a Ghidra {@link Function} into a {@link FuncMetadata} ready to serialize — the
 * inverse of {@link MetadataApplier}.
 *
 * <p>Each part is extracted independently, so a prototype that cannot be encoded costs only
 * the prototype: the comments and frame still go out. Refusals are recorded in
 * {@link #getWarnings()} rather than thrown.
 *
 * <p>Nothing here writes to the program, so no transaction is needed.
 */
public final class MetadataExtractor {

    private final Program program;
    private final ExtractOptions options;
    private final List<String> warnings = new ArrayList<>();

    public MetadataExtractor(Program program, ExtractOptions options) {
        this.program = program;
        this.options = options != null ? options : new ExtractOptions();
    }

    public List<String> getWarnings() {
        return warnings;
    }

    public void clearWarnings() {
        warnings.clear();
    }

    /**
     * Extracts everything worth publishing about a function.
     *
     * @return the metadata, which may be empty — check {@link FuncMetadata#hasAnything()}
     *         before pushing, since a blob with nothing in it is not worth the bytes
     */
    public FuncMetadata extract(Function function) {
        FuncMetadata md = new FuncMetadata();

        if (options.includePrototype) {
            extractPrototype(function, md);
        }
        if (options.includeComments) {
            extractComments(function, md);
        }
        if (options.includeStackFrame) {
            extractStackFrame(function, md);
        }
        return md;
    }

    // -------------------------------------------------------------------------
    // Prototype
    // -------------------------------------------------------------------------

    private void extractPrototype(Function function, FuncMetadata md) {
        boolean auto = isAutoSignature(function);
        if (auto && !options.includeAutoPrototypes) {
            return;
        }
        try {
            TInfo t = new TInfo();
            t.baseType = TypeCodes.BT_FUNC;
            t.flags = TypeCodes.BTMT_DEFCALL;

            TInfo.FuncData fn = new TInfo.FuncData();
            int cc = TypeEncoder.fromGhidraConvention(function.getCallingConventionName());
            fn.returnType = TypeEncoder.encode(function.getReturnType());
            fn.varArgs = function.hasVarArgs();

            // Auto-generated parameters (`this`, `__return_storage_ptr__`) are Ghidra's own
            // bookkeeping for the convention, not part of the declared signature, so the
            // formal parameter list is what should go on the wire.
            List<String> names = new ArrayList<>();
            for (Parameter p : function.getParameters()) {
                if (p.isAutoParameter()) {
                    continue;
                }
                TInfo.FuncArg arg = new TInfo.FuncArg();
                arg.type = TypeEncoder.encode(p.getFormalDataType());
                arg.name = p.getName();
                fn.args.add(arg);
                names.add(p.getName() == null ? "" : p.getName());
            }

            if (function.hasVarArgs()) {
                // IDA folds varargs into the convention rather than flagging it separately.
                cc = TypeCodes.CM_CC_ELLIPSIS;
            } else if (fn.args.isEmpty()) {
                cc = TypeCodes.CM_CC_VOIDARG;
            } else if (cc == TypeCodes.CM_CC_UNKNOWN) {
                // A named list with no usable convention still needs one that means "the
                // arguments are these"; CM_CC_UNKNOWN would read as "prototype unknown".
                cc = TypeCodes.CM_CC_CDECL;
            }
            fn.cc = cc;
            fn.cm = cc << 4;
            t.func = fn;

            // Fail here rather than at push time, so a rejected prototype does not take the
            // comments down with it.
            TInfoWriter.write(t);

            md.prototype = t;
            md.parameterNames = names;
            md.typeIsAuto = auto;
        } catch (TInfoWriter.UnsupportedTypeException e) {
            warnings.add(function.getName() + ": prototype not encodable: " + e.getMessage());
        }
    }

    /**
     * Whether IDA should treat the prototype as a guess.
     *
     * Ghidra's signature source is the right signal: anything the user or an importer set
     * is deliberate, while an analyzer's guess is not. IDA uses the same distinction to
     * decide whether a pulled prototype may overwrite a local one.
     */
    private static boolean isAutoSignature(Function function) {
        SourceType source = function.getSignatureSource();
        return source != SourceType.USER_DEFINED && source != SourceType.IMPORTED;
    }

    // -------------------------------------------------------------------------
    // Comments
    // -------------------------------------------------------------------------

    private void extractComments(Function function, FuncMetadata md) {
        Address entry = function.getEntryPoint();
        Listing listing = program.getListing();

        String plate = listing.getComment(CommentType.PLATE, entry);
        if (plate != null && !plate.isEmpty()) {
            md.funcComment = plate;
        }
        String rep = listing.getComment(CommentType.REPEATABLE, entry);
        if (rep != null && !rep.isEmpty()) {
            md.funcRepeatableComment = rep;
        }

        collectInsnComments(function, CommentType.EOL, md.insnComments, false);
        // The entry point's repeatable comment is already the function comment; emitting it
        // again as an instruction comment would duplicate it on the far side.
        collectInsnComments(function, CommentType.REPEATABLE, md.insnRepeatableComments, true);
        collectExtraComments(function, md);
    }

    private void collectInsnComments(Function function, CommentType type,
                                     List<FuncMetadata.InsnComment> out, boolean skipEntry) {
        Address entry = function.getEntryPoint();
        Listing listing = program.getListing();
        AddressIterator it =
            listing.getCommentAddressIterator(type, function.getBody(), true);

        while (it.hasNext()) {
            Address addr = it.next();
            if (skipEntry && addr.equals(entry)) {
                continue;
            }
            String text = listing.getComment(type, addr);
            if (text == null || text.isEmpty()) {
                continue;
            }
            long offset = offsetOf(function, addr);
            if (offset < 0) {
                continue;
            }
            FuncMetadata.InsnComment c = new FuncMetadata.InsnComment();
            c.offset = offset;
            c.text = text;
            out.add(c);
        }
        out.sort(Comparator.comparingLong(c -> c.offset));
    }

    private void collectExtraComments(Function function, FuncMetadata md) {
        Listing listing = program.getListing();
        // Pre and post comments live at the same site, so walk both and merge by address.
        java.util.TreeMap<Long, FuncMetadata.ExtraComment> byOffset = new java.util.TreeMap<>();

        for (CommentType type : new CommentType[] { CommentType.PRE, CommentType.POST }) {
            AddressIterator it =
                listing.getCommentAddressIterator(type, function.getBody(), true);
            while (it.hasNext()) {
                Address addr = it.next();
                String text = listing.getComment(type, addr);
                if (text == null || text.isEmpty()) {
                    continue;
                }
                long offset = offsetOf(function, addr);
                if (offset < 0) {
                    continue;
                }
                FuncMetadata.ExtraComment c =
                    byOffset.computeIfAbsent(offset, o -> {
                        FuncMetadata.ExtraComment e = new FuncMetadata.ExtraComment();
                        e.offset = o;
                        e.anterior = "";
                        e.posterior = "";
                        return e;
                    });
                if (type == CommentType.PRE) {
                    c.anterior = text;
                } else {
                    c.posterior = text;
                }
            }
        }
        md.extraComments.addAll(byOffset.values());
    }

    /** Byte offset of an address from the entry point, or -1 if it is behind it. */
    private static long offsetOf(Function function, Address addr) {
        try {
            long offset = addr.subtract(function.getEntryPoint());
            return offset >= 0 ? offset : -1;
        } catch (IllegalArgumentException e) {
            // Different address space — not something we can express as an offset.
            return -1;
        }
    }

    // -------------------------------------------------------------------------
    // Stack frame
    // -------------------------------------------------------------------------

    /**
     * Converts Ghidra's stack variables into IDA's frame coordinates.
     *
     * This inverts {@link MetadataApplier}'s conversion exactly:
     * {@code idaOffset = ghidraOffset + localSize + savedRegs - returnAddressOffset}.
     *
     * <p>{@code savedRegs} is emitted as zero because Ghidra does not model a saved-register
     * area separately from its locals — the whole region below the return address is the
     * local size. That keeps a Ghidra push and a Ghidra pull consistent with each other;
     * against IDA the individual variable offsets still land correctly, since only the sum
     * of the two fields is used to place them.
     */
    private void extractStackFrame(Function function, FuncMetadata md) {
        StackFrame stack = function.getStackFrame();
        if (stack == null || !stack.growsNegative()) {
            return;
        }

        Variable[] locals = function.getLocalVariables();
        if (locals.length == 0) {
            return;
        }

        FuncMetadata.FrameDesc fd = new FuncMetadata.FrameDesc();
        fd.localSize = stack.getLocalSize();
        fd.savedRegsSize = 0;
        fd.argSize = function.isStackPurgeSizeValid() ? Math.max(0, function.getStackPurgeSize()) : 0;

        long base = fd.localSize + fd.savedRegsSize;
        int returnAddressOffset = stack.getReturnAddressOffset();

        for (Variable v : locals) {
            if (!v.isStackVariable()) {
                continue;  // register locals have no frame offset to publish
            }
            FuncMetadata.FrameVar fv = new FuncMetadata.FrameVar();
            fv.name = v.getName();
            fv.offset = v.getStackOffset() + base - returnAddressOffset;
            fv.hasOffset = true;

            int length = v.getLength();
            if (length > 0) {
                fv.sizeBytes = length;
                fv.hasSize = true;
            }

            String comment = v.getComment();
            if (comment != null && !comment.isEmpty()) {
                fv.comment = comment;
            }

            fv.type = encodeVariableType(function, v);
            fd.vars.add(fv);
        }

        if (!fd.vars.isEmpty()) {
            fd.vars.sort(Comparator.comparingLong(v -> v.offset));
            md.frame = fd;
        }
    }

    /** A variable's type, or null when it cannot be encoded — the variable still goes out. */
    private TInfo encodeVariableType(Function function, Variable v) {
        try {
            return TypeEncoder.encode(v.getDataType());
        } catch (TInfoWriter.UnsupportedTypeException e) {
            warnings.add(function.getName() + ": stack variable " + v.getName()
                + " type not encodable: " + e.getMessage());
            return null;
        }
    }
}
