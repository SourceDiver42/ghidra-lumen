package lumen;

import docking.action.DockingAction;
import docking.action.MenuData;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.*;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskLauncher;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

//@formatter:off
@PluginInfo(
    status        = PluginStatus.STABLE,
    packageName   = "Lumen",
    category      = PluginCategoryNames.COMMON,
    shortDescription = "Lumen/Lumina Client",
    description   = "Pull and push function metadata to/from a Lumen server " +
                    "(open-source Lumina-compatible server). " +
                    "Enables sharing function names across Ghidra sessions."
)
//@formatter:on
public class LumenPlugin extends ProgramPlugin {

    // Option keys — also referenced by LumenSettingsDialog
    static final String OPTIONS_CATEGORY = "Lumen";
    static final String OPT_HOST      = "host";
    static final String OPT_PORT      = "port";
    static final String OPT_TLS       = "useTls";
    static final String OPT_TRUST_ALL = "trustAllCerts";
    static final String OPT_USERNAME  = "username";
    static final String OPT_PASSWORD  = "password";

    public LumenPlugin(PluginTool tool) {
        super(tool);
        registerOptions();
        createActions();
    }

    // -------------------------------------------------------------------------
    // Setup
    // -------------------------------------------------------------------------

    private void registerOptions() {
        ToolOptions opts = tool.getOptions(OPTIONS_CATEGORY);
        opts.registerOption(OPT_HOST,      "localhost", null, "Lumen server hostname or IP");
        opts.registerOption(OPT_PORT,      1234,        null, "Lumen server port");
        opts.registerOption(OPT_TLS,       true,        null, "Connect with TLS/SSL");
        opts.registerOption(OPT_TRUST_ALL, true,        null, "Trust self-signed server certificates");
        opts.registerOption(OPT_USERNAME,  "guest",     null, "Authentication username");
        opts.registerOption(OPT_PASSWORD,  "guest",     null, "Authentication password");
    }

    private void createActions() {
        DockingAction pullAction = new DockingAction("Pull Function Names", getName()) {
            @Override
            public void actionPerformed(docking.ActionContext ctx) { pullFunctionNames(); }

            @Override
            public boolean isEnabledForContext(docking.ActionContext ctx) {
                return currentProgram != null;
            }
        };
        pullAction.setMenuBarData(new MenuData(
            new String[]{"Tools", "Lumen", "Pull Function Names"}));
        tool.addAction(pullAction);

        DockingAction pushAction = new DockingAction("Push Function Names", getName()) {
            @Override
            public void actionPerformed(docking.ActionContext ctx) { pushFunctionNames(); }

            @Override
            public boolean isEnabledForContext(docking.ActionContext ctx) {
                return currentProgram != null;
            }
        };
        pushAction.setMenuBarData(new MenuData(
            new String[]{"Tools", "Lumen", "Push Function Names"}));
        tool.addAction(pushAction);

        DockingAction settingsAction = new DockingAction("Lumen Settings", getName()) {
            @Override
            public void actionPerformed(docking.ActionContext ctx) { openSettings(); }
        };
        settingsAction.setMenuBarData(new MenuData(
            new String[]{"Tools", "Lumen", "Settings..."}));
        tool.addAction(settingsAction);
    }

    private LumenClient createClient() {
        ToolOptions opts = tool.getOptions(OPTIONS_CATEGORY);
        return new LumenClient(
            opts.getString(OPT_HOST,      "localhost"),
            opts.getInt(   OPT_PORT,      1234),
            opts.getBoolean(OPT_TLS,      true),
            opts.getBoolean(OPT_TRUST_ALL,true),
            opts.getString(OPT_USERNAME,  "guest"),
            opts.getString(OPT_PASSWORD,  "guest")
        );
    }

    // -------------------------------------------------------------------------
    // Pull
    // -------------------------------------------------------------------------

    private void pullFunctionNames() {
        Program program = currentProgram;
        if (program == null) return;

        LumenClient client = createClient();
        int[] stats = {0, 0};  // [found, applied]
        String[] errorHolder = {null};

        TaskLauncher.launchModal("Pulling Function Names from Lumen", monitor -> {
            try {
                FunctionManager fm = program.getFunctionManager();
                List<Function>    funcs = new ArrayList<>();
                List<FunctionInfo> infos = new ArrayList<>();

                monitor.setMessage("Computing function hashes…");
                monitor.setMaximum(fm.getFunctionCount());
                int i = 0;
                for (Function f : fm.getFunctions(true)) {
                    monitor.checkCancelled();
                    monitor.setProgress(i++);
                    byte[] hash = FunctionHasher.computeHash(f, program);
                    funcs.add(f);
                    infos.add(new FunctionInfo(
                        f.getEntryPoint(), f.getName(), f.getBody().getNumAddresses(), hash));
                }

                if (infos.isEmpty()) return;

                int arch = program.getDefaultPointerSize() == 8 ? 1 : 0;

                monitor.setMessage("Connecting to Lumen server…");
                client.connect();

                monitor.setMessage("Querying " + infos.size() + " functions…");
                List<PulledFunction> results = client.pullFunctions(arch, infos);
                client.disconnect();

                for (PulledFunction pf : results) {
                    if (pf.found && pf.name != null && !pf.name.isEmpty()) stats[0]++;
                }
                if (stats[0] == 0) return;

                monitor.setMessage("Applying " + stats[0] + " names…");
                int txId = program.startTransaction("Lumen: Apply Pulled Function Names");
                try {
                    for (int j = 0; j < Math.min(funcs.size(), results.size()); j++) {
                        PulledFunction pf = results.get(j);
                        if (!pf.found || pf.name == null || pf.name.isEmpty()) continue;
                        Function f = funcs.get(j);
                        // Only rename auto-generated names to avoid overwriting user work
                        if (f.getSymbol().getSource() == SourceType.DEFAULT) {
                            try {
                                f.setName(pf.name, SourceType.ANALYSIS);
                                stats[1]++;
                            } catch (InvalidInputException | ghidra.util.exception.DuplicateNameException e) {
                                // Skip functions where the name conflicts
                            }
                        }
                    }
                    program.endTransaction(txId, true);
                } catch (Exception e) {
                    program.endTransaction(txId, false);
                    throw e;
                }

            } catch (CancelledException ignored) {
            } catch (Exception e) {
                errorHolder[0] = e.getMessage();
            } finally {
                client.disconnect();
            }
        });

        if (errorHolder[0] != null) {
            Msg.showError(getClass(), null, "Lumen Error", errorHolder[0]);
        } else if (stats[0] == 0) {
            Msg.showInfo(getClass(), null, "Lumen", "No matching functions found on server.");
        } else {
            Msg.showInfo(getClass(), null, "Lumen",
                "Found " + stats[0] + " matching functions; applied " + stats[1] + " names.");
        }
    }

    // -------------------------------------------------------------------------
    // Push
    // -------------------------------------------------------------------------

    private void pushFunctionNames() {
        Program program = currentProgram;
        if (program == null) return;

        LumenClient client = createClient();
        int[] stats = {0, 0};  // [pushed, new_on_server]
        String[] errorHolder = {null};

        TaskLauncher.launchModal("Pushing Function Names to Lumen", monitor -> {
            try {
                FunctionManager fm = program.getFunctionManager();
                List<FunctionInfo> infos = new ArrayList<>();

                monitor.setMessage("Collecting named functions…");
                monitor.setMaximum(fm.getFunctionCount());
                int i = 0;
                for (Function f : fm.getFunctions(true)) {
                    monitor.checkCancelled();
                    monitor.setProgress(i++);
                    // Only push functions with a user/analysis-assigned name
                    if (f.getSymbol().getSource() == SourceType.DEFAULT) continue;
                    if (f.isThunk()) continue;
                    byte[] hash = FunctionHasher.computeHash(f, program);
                    infos.add(new FunctionInfo(
                        f.getEntryPoint(), f.getName(), f.getBody().getNumAddresses(), hash));
                }

                if (infos.isEmpty()) {
                    errorHolder[0] = "NONE";  // sentinel: no functions to push
                    return;
                }

                stats[0] = infos.size();

                String filePath = program.getExecutablePath();
                if (filePath == null) filePath = "";
                byte[] md5 = parseMd5(program.getExecutableMD5());
                String hostname = localHostname();

                monitor.setMessage("Connecting to Lumen server…");
                client.connect();

                monitor.setMessage("Pushing " + infos.size() + " functions…");
                long[] results = client.pushFunctions(infos, "", filePath, md5, hostname);
                client.disconnect();

                for (long status : results) {
                    if (status == 1) stats[1]++;
                }

            } catch (CancelledException ignored) {
            } catch (Exception e) {
                errorHolder[0] = e.getMessage();
            } finally {
                client.disconnect();
            }
        });

        if ("NONE".equals(errorHolder[0])) {
            Msg.showInfo(getClass(), null, "Lumen",
                "No user-defined function names to push.\n" +
                "Rename some functions first (auto-generated FUN_xxx names are skipped).");
        } else if (errorHolder[0] != null) {
            Msg.showError(getClass(), null, "Lumen Error", errorHolder[0]);
        } else if (stats[0] > 0) {
            Msg.showInfo(getClass(), null, "Lumen",
                "Pushed " + stats[0] + " functions; " + stats[1] + " were new to the server.");
        }
    }

    // -------------------------------------------------------------------------
    // Settings
    // -------------------------------------------------------------------------

    private void openSettings() {
        LumenSettingsDialog dlg = new LumenSettingsDialog(tool);
        tool.showDialog(dlg);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static byte[] parseMd5(String hex) {
        if (hex == null || hex.length() != 32) return new byte[16];
        try {
            byte[] out = new byte[16];
            for (int i = 0; i < 16; i++) {
                out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            }
            return out;
        } catch (NumberFormatException e) {
            return new byte[16];
        }
    }

    private static String localHostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "ghidra";
        }
    }
}
