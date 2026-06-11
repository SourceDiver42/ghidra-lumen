package lumen;

import docking.action.DockingAction;
import docking.action.MenuData;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.*;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.util.Msg;

//@formatter:off
@PluginInfo(
    status        = PluginStatus.STABLE,
    packageName   = "Lumen",
    category      = PluginCategoryNames.COMMON,
    shortDescription = "Lumen/Lumina Client",
    description   = "Pull and push function metadata to/from a Lumen server."
)
//@formatter:on
public class LumenPlugin extends ProgramPlugin {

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

    private void pullFunctionNames() {
        Msg.showInfo(getClass(), null, "Lumen", "Pull not yet implemented.");
    }

    private void pushFunctionNames() {
        Msg.showInfo(getClass(), null, "Lumen", "Push not yet implemented.");
    }

    private void openSettings() {
        Msg.showInfo(getClass(), null, "Lumen", "Settings not yet implemented.");
    }
}
