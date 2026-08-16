package lumen;

import docking.DialogComponentProvider;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.PluginTool;

import lumen.hash.HasherRegistry;
import lumen.hash.NormalizedMd5Hasher;

import javax.swing.*;
import java.awt.*;

/** Modal dialog for the server connection and what pull and push are allowed to do. */
class LumenSettingsDialog extends DialogComponentProvider {

    private final PluginTool tool;

    private JTextField hostField;
    private JSpinner portSpinner;
    private JCheckBox tlsCheckBox;
    private JCheckBox trustAllCheckBox;
    private JTextField usernameField;
    private JPasswordField passwordField;

    private JCheckBox applyNamesCheckBox;
    private JCheckBox applyTypesCheckBox;
    private JCheckBox applyCommentsCheckBox;
    private JCheckBox applyFrameCheckBox;
    private JCheckBox applyAutoTypesCheckBox;
    private JCheckBox overwriteUserCheckBox;

    private JCheckBox pushTypesCheckBox;
    private JCheckBox pushCommentsCheckBox;
    private JCheckBox pushFrameCheckBox;
    private JCheckBox pushAutoTypesCheckBox;

    private JComboBox<String> hasherCombo;
    private JLabel hasherNote;

    LumenSettingsDialog(PluginTool tool) {
        super("Lumen Server Settings", true, false, true, false);
        this.tool = tool;

        addWorkPanel(buildPanel());
        addOKButton();
        addCancelButton();

        loadFromOptions();
    }

    @Override
    protected void okCallback() {
        saveToOptions();
        close();
    }

    // -------------------------------------------------------------------------

    private JPanel buildPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;

        int row = 0;

        row = addRow(panel, gbc, row, "Host:", hostField = new JTextField(22));
        row = addRow(panel, gbc, row, "Port:",
            portSpinner = new JSpinner(new SpinnerNumberModel(1234, 1, 65535, 1)));
        tlsCheckBox = new JCheckBox();
        row = addRow(panel, gbc, row, "Use TLS:", tlsCheckBox);
        trustAllCheckBox = new JCheckBox("(accept self-signed certificates)");
        row = addRow(panel, gbc, row, "Trust all certs:", trustAllCheckBox);
        row = addRow(panel, gbc, row, "Username:", usernameField = new JTextField(22));
        row = addRow(panel, gbc, row, "Password:", passwordField = new JPasswordField(22));

        row = addSeparator(panel, gbc, row, "On pull, apply:");
        applyNamesCheckBox = new JCheckBox("Function names");
        row = addWideRow(panel, gbc, row, applyNamesCheckBox);
        applyTypesCheckBox = new JCheckBox("Prototypes (return type, parameters, calling convention)");
        row = addWideRow(panel, gbc, row, applyTypesCheckBox);
        applyCommentsCheckBox = new JCheckBox("Comments");
        row = addWideRow(panel, gbc, row, applyCommentsCheckBox);
        applyFrameCheckBox = new JCheckBox("Stack frame variables");
        row = addWideRow(panel, gbc, row, applyFrameCheckBox);

        applyAutoTypesCheckBox = new JCheckBox("Include prototypes IDA generated automatically");
        applyAutoTypesCheckBox.setToolTipText(
            "IDA marks guessed prototypes as auto-generated. They are worth less than "
            + "hand-written ones, so they are skipped unless you ask for them.");
        row = addWideRow(panel, gbc, row, applyAutoTypesCheckBox);

        overwriteUserCheckBox = new JCheckBox("Overwrite data I defined myself");
        overwriteUserCheckBox.setToolTipText(
            "When off, anything whose source is User Defined is left untouched and only "
            + "auto-analysis and imported markup is replaced.");
        row = addWideRow(panel, gbc, row, overwriteUserCheckBox);

        row = addSeparator(panel, gbc, row, "On push, publish:");
        pushTypesCheckBox = new JCheckBox("Prototypes (return type, parameters, calling convention)");
        row = addWideRow(panel, gbc, row, pushTypesCheckBox);
        pushCommentsCheckBox = new JCheckBox("Comments");
        row = addWideRow(panel, gbc, row, pushCommentsCheckBox);
        pushFrameCheckBox = new JCheckBox("Stack frame variables");
        row = addWideRow(panel, gbc, row, pushFrameCheckBox);

        pushAutoTypesCheckBox = new JCheckBox("Include prototypes Ghidra guessed");
        pushAutoTypesCheckBox.setToolTipText(
            "An analyser's guess is roughly what the puller's own analyser would produce, so "
            + "publishing it adds noise without adding information \u2014 and it arrives looking "
            + "like someone checked it.");
        row = addWideRow(panel, gbc, row, pushAutoTypesCheckBox);

        row = addSeparator(panel, gbc, row, "Fingerprint:");
        hasherCombo = new JComboBox<>(
            HasherRegistry.all().keySet().toArray(new String[0]));
        row = addRow(panel, gbc, row, "Algorithm:", hasherCombo);
        hasherNote = new JLabel();
        hasherNote.setFont(hasherNote.getFont().deriveFont(Font.ITALIC));
        row = addWideRow(panel, gbc, row, hasherNote);

        // Show/hide trust-all based on TLS toggle
        tlsCheckBox.addActionListener(e -> trustAllCheckBox.setEnabled(tlsCheckBox.isSelected()));
        // The auto-type options only mean anything when prototypes are in play.
        applyTypesCheckBox.addActionListener(
            e -> applyAutoTypesCheckBox.setEnabled(applyTypesCheckBox.isSelected()));
        pushTypesCheckBox.addActionListener(
            e -> pushAutoTypesCheckBox.setEnabled(pushTypesCheckBox.isSelected()));
        hasherCombo.addActionListener(e -> updateHasherNote());

        return panel;
    }

    private int addWideRow(JPanel panel, GridBagConstraints gbc, int row, JComponent field) {
        gbc.gridx = 0; gbc.gridy = row; gbc.gridwidth = 2;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(field, gbc);
        gbc.gridwidth = 1;
        return row + 1;
    }

    private int addSeparator(JPanel panel, GridBagConstraints gbc, int row, String title) {
        JLabel label = new JLabel(title);
        label.setFont(label.getFont().deriveFont(Font.BOLD));
        label.setBorder(BorderFactory.createEmptyBorder(10, 0, 0, 0));
        return addWideRow(panel, gbc, row, label);
    }

    private int addRow(JPanel panel, GridBagConstraints gbc, int row, String label, JComponent field) {
        gbc.gridx = 0; gbc.gridy = row; gbc.fill = GridBagConstraints.NONE;
        panel.add(new JLabel(label), gbc);
        gbc.gridx = 1; gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(field, gbc);
        return row + 1;
    }

    private void loadFromOptions() {
        ToolOptions opts = tool.getOptions(LumenPlugin.OPTIONS_CATEGORY);
        hostField.setText(opts.getString(LumenPlugin.OPT_HOST, "localhost"));
        portSpinner.setValue(opts.getInt(LumenPlugin.OPT_PORT, 1234));
        boolean tls = opts.getBoolean(LumenPlugin.OPT_TLS, true);
        tlsCheckBox.setSelected(tls);
        trustAllCheckBox.setSelected(opts.getBoolean(LumenPlugin.OPT_TRUST_ALL, true));
        trustAllCheckBox.setEnabled(tls);
        usernameField.setText(opts.getString(LumenPlugin.OPT_USERNAME, "guest"));
        passwordField.setText(opts.getString(LumenPlugin.OPT_PASSWORD, "guest"));

        boolean applyTypes = opts.getBoolean(LumenPlugin.OPT_APPLY_TYPES, true);
        applyNamesCheckBox.setSelected(opts.getBoolean(LumenPlugin.OPT_APPLY_NAMES, true));
        applyTypesCheckBox.setSelected(applyTypes);
        applyCommentsCheckBox.setSelected(opts.getBoolean(LumenPlugin.OPT_APPLY_COMMENTS, true));
        applyFrameCheckBox.setSelected(opts.getBoolean(LumenPlugin.OPT_APPLY_FRAME, true));
        applyAutoTypesCheckBox.setSelected(
            opts.getBoolean(LumenPlugin.OPT_APPLY_AUTO_TYPES, false));
        applyAutoTypesCheckBox.setEnabled(applyTypes);
        overwriteUserCheckBox.setSelected(opts.getBoolean(LumenPlugin.OPT_OVERWRITE_USER, false));

        boolean pushTypes = opts.getBoolean(LumenPlugin.OPT_PUSH_TYPES, true);
        pushTypesCheckBox.setSelected(pushTypes);
        pushCommentsCheckBox.setSelected(opts.getBoolean(LumenPlugin.OPT_PUSH_COMMENTS, true));
        pushFrameCheckBox.setSelected(opts.getBoolean(LumenPlugin.OPT_PUSH_FRAME, true));
        pushAutoTypesCheckBox.setSelected(
            opts.getBoolean(LumenPlugin.OPT_PUSH_AUTO_TYPES, false));
        pushAutoTypesCheckBox.setEnabled(pushTypes);

        hasherCombo.setSelectedItem(
            opts.getString(LumenPlugin.OPT_HASHER, HasherRegistry.defaultId()));
        updateHasherNote();
    }

    /**
     * Explains what the selected algorithm can match.
     *
     * Worth spelling out in the dialog rather than only in the docs: choosing a fingerprint
     * decides which pool of server data you can see, and a mismatch with your collaborators
     * produces no results rather than an error, which is impossible to diagnose from the UI.
     */
    private void updateHasherNote() {
        Object selected = hasherCombo.getSelectedItem();
        String text;
        if (NormalizedMd5Hasher.ID.equals(selected)) {
            text = "Matches the same function across different builds. "
                 + "Everyone sharing the server must select this too.";
        } else {
            text = "Matches byte-identical functions only \u2014 use when everyone is "
                 + "analysing the same binary.";
        }
        hasherNote.setText("<html><i>" + text + "</i></html>");
    }

    private void saveToOptions() {
        ToolOptions opts = tool.getOptions(LumenPlugin.OPTIONS_CATEGORY);
        opts.setString(LumenPlugin.OPT_HOST, hostField.getText().trim());
        opts.setInt(LumenPlugin.OPT_PORT, (Integer) portSpinner.getValue());
        opts.setBoolean(LumenPlugin.OPT_TLS, tlsCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_TRUST_ALL, trustAllCheckBox.isSelected());
        opts.setString(LumenPlugin.OPT_USERNAME, usernameField.getText().trim());
        opts.setString(LumenPlugin.OPT_PASSWORD, new String(passwordField.getPassword()));

        opts.setBoolean(LumenPlugin.OPT_APPLY_NAMES, applyNamesCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_APPLY_TYPES, applyTypesCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_APPLY_COMMENTS, applyCommentsCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_APPLY_FRAME, applyFrameCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_APPLY_AUTO_TYPES, applyAutoTypesCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_OVERWRITE_USER, overwriteUserCheckBox.isSelected());

        opts.setBoolean(LumenPlugin.OPT_PUSH_TYPES, pushTypesCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_PUSH_COMMENTS, pushCommentsCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_PUSH_FRAME, pushFrameCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_PUSH_AUTO_TYPES, pushAutoTypesCheckBox.isSelected());

        Object hasher = hasherCombo.getSelectedItem();
        if (hasher != null) {
            opts.setString(LumenPlugin.OPT_HASHER, hasher.toString());
        }
    }
}
