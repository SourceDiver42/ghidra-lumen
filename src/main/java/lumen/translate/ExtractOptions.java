package lumen.translate;

/**
 * What a push is allowed to publish about a function.
 *
 * Unlike {@link ApplyOptions}, the defaults here are permissive: a push sends your work to
 * a shared server, and the risk is publishing too little to be useful rather than damaging
 * anything locally. The flags exist so a user who considers their comments private can
 * still share names and prototypes.
 */
public final class ExtractOptions {

    /** Publish the prototype: return type, parameters, calling convention. */
    public boolean includePrototype = true;
    /** Publish function and instruction comments. */
    public boolean includeComments = true;
    /** Publish stack frame variable names, offsets and types. */
    public boolean includeStackFrame = true;

    /**
     * Publish prototypes Ghidra's analyzers guessed rather than a person asserting them.
     *
     * Off by default. An analyzer's guess is roughly what the puller's own analyzer would
     * already produce, so pushing it adds noise to the server without adding information —
     * and it arrives labelled as though someone had checked it.
     */
    public boolean includeAutoPrototypes = false;

    public static ExtractOptions defaults() {
        return new ExtractOptions();
    }
}
