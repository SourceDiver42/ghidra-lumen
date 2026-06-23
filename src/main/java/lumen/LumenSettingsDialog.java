package lumen;

import docking.DialogComponentProvider;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.PluginTool;

import javax.swing.*;
import java.awt.*;

/** Modal dialog for configuring the Lumen server connection. */
class LumenSettingsDialog extends DialogComponentProvider {

    private final PluginTool tool;

    private JTextField hostField;
    private JSpinner portSpinner;
    private JCheckBox tlsCheckBox;
    private JCheckBox trustAllCheckBox;
    private JTextField usernameField;
    private JPasswordField passwordField;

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

        // Show/hide trust-all based on TLS toggle
        tlsCheckBox.addActionListener(e -> trustAllCheckBox.setEnabled(tlsCheckBox.isSelected()));

        return panel;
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
    }

    private void saveToOptions() {
        ToolOptions opts = tool.getOptions(LumenPlugin.OPTIONS_CATEGORY);
        opts.setString(LumenPlugin.OPT_HOST, hostField.getText().trim());
        opts.setInt(LumenPlugin.OPT_PORT, (Integer) portSpinner.getValue());
        opts.setBoolean(LumenPlugin.OPT_TLS, tlsCheckBox.isSelected());
        opts.setBoolean(LumenPlugin.OPT_TRUST_ALL, trustAllCheckBox.isSelected());
        opts.setString(LumenPlugin.OPT_USERNAME, usernameField.getText().trim());
        opts.setString(LumenPlugin.OPT_PASSWORD, new String(passwordField.getPassword()));
    }
}
