package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.core.Registration;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.net.MalformedURLException;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * AWS IP Rotator Burp Extension
 *
 * This extension automatically rewrites requests to route through AWS IP Rotator gateways.
 * It modifies the SNI, Host header, and prepends the gateway path to all matching requests.
 */
public class AwsIpRotatorExtension implements BurpExtension {
    // Blacklist of banned stage names (common AWS/security terms that may be flagged)
    private static final String[] BANNED_STAGE_NAMES = {
        "proxy", "fireprox", "api", "aws", "gateway", "prod", "production",
        "dev", "development", "test", "staging", "vpn", "tunnel", "forward",
        "redirect", "bypass", "rotate", "rotation", "security", "pentest"
    };

    private static final String OLD_BURP = "[AWS IP Rotator] This Burp cannot answer a request from an extension (that needs "
            + "Burp 2026.4 or later). Rotated requests are handed back to Burp to send, so Burp picks their upstream HTTP "
            + "version: with Burp's upstream HTTP/2 on, HTTP/1.1 clients can get an unreadable HTTP/2 response.";

    private MontoyaApi api;
    private Logging logging;
    private AwsIpRotatorConfig config;
    private AwsIpRotatorManager awsManager;
    private final GatewayAdministration gatewayAdmin = new GatewayAdministration();
    private boolean bridgeRegistered;
    private JCheckBox allowMcp;
    private volatile boolean unloaded;
    private JPanel mainPanel;
    private DefaultTableModel gatewaysTableModel;
    private MappingTableModel mappingsTableModel;
    private Runnable refreshMappingDetails = () -> { };
    private JButton refreshButton;
    private JButton deleteButton;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.logging = api.logging();
        this.config = new AwsIpRotatorConfig();

        // Set extension name
        api.extension().setName("AWS IP Rotator");

        // Load persisted domain mappings from Burp project
        loadDomainMappings();

        // Register HTTP handler
        api.http().registerHttpHandler(new AwsIpRotatorHttpHandler());

        registerGatewayAdministration();

        // Create and register UI
        createUI();
        api.userInterface().registerSuiteTab("AWS IP Rotator", mainPanel);

        // Register context menu provider for right-click "Send to AWS IP Rotator"
        api.userInterface().registerContextMenuItemsProvider(new AwsIpRotatorContextMenuProvider());

        logging.logToOutput("AWS IP Rotator loaded successfully!");
        logging.logToOutput("Configure multi-region rotation in the 'AWS IP Rotator' tab");
    }

    private void registerGatewayAdministration() {
        try {
            var server = java.lang.management.ManagementFactory.getPlatformMBeanServer();
            var name = new javax.management.ObjectName(GatewayAdministration.OBJECT_NAME);
            api.extension().registerUnloadingHandler(() -> {
                unloaded = true;
                gatewayAdmin.setMappingAccess(null);
                gatewayAdmin.setProbe(null);
                gatewayAdmin.disable();
                if (bridgeRegistered) {
                    try { server.unregisterMBean(name); }
                    catch (javax.management.JMException e) { logging.logToError("Could not unregister gateway administration."); }
                }
            });
            gatewayAdmin.setProbe(new GatewayProbe(this::sendThroughGateway));
            server.registerMBean(gatewayAdmin, name);
            bridgeRegistered = true;
        } catch (javax.management.JMException | SecurityException e) {
            logging.logToError("Gateway administration is unavailable (JMX registration failed). The rotator UI still works.");
        }
    }

    // Sent straight to the gateway host, which the rotator's handler leaves alone, so the master switch and mapping state don't apply.
    private GatewayProbe.Reply sendThroughGateway(String url, String method, java.util.List<GatewayProbe.Header> headers,
                                                  java.time.Duration timeout) {
        HttpRequest request = HttpRequest.httpRequestFromUrl(url).withMethod(method);
        for (var header : headers) request = request.withHeader(header.name(), header.value());
        HttpRequestResponse exchange = api.http().sendRequest(request,
                burp.api.montoya.http.RequestOptions.requestOptions().withResponseTimeout(timeout.toMillis()));
        if (exchange == null || !exchange.hasResponse()) return null;
        var response = exchange.response();
        String awsError = null;
        String contentType = null;
        boolean relayed = false;
        for (var header : response.headers()) {
            if (awsError == null && header.name().equalsIgnoreCase("x-amzn-ErrorType")) awsError = header.value();
            if (contentType == null && header.name().equalsIgnoreCase("Content-Type")) contentType = header.value();
            if (header.name().regionMatches(true, 0, "x-amzn-Remapped-", 0, 16)) relayed = true;
        }
        return new GatewayProbe.Reply(response.statusCode(), awsError, contentType, response.body().length(), response.bodyToString(),
                relayed);
    }

    private void enableGatewayAdministration(AwsIpRotatorManager manager) {
        GatewayCleanup cleanup = new GatewayCleanup(manager.cleanupBackend(),
                new GatewayCleanup.Mappings() {
                    public boolean uses(GatewayCleanup.Resource r) { return UiCall.run(() -> isMapped(r)); }
                    public boolean editable() { return gatewayAdmin.hasMappingAccess(); }
                    public com.google.gson.JsonArray remove(GatewayCleanup.Resource r) { return removeFromMappings(r); }
                },
                r -> {
                    logging.logToOutput("MCP cleanup: REST API " + r.id() + " in " + r.region() + " is deleted");
                    SwingUtilities.invokeLater(() -> {
                        if (!unloaded && awsManager == manager) removeGatewayRow(r.region(), r.id());
                    });
                });
        var inventory = manager.inventory();
        var creation = new GatewayCreation(
                (region, position, target) -> {
                    long started = System.nanoTime();
                    String page = inventory.creationPage(region, position, target);
                    logging.logToOutput("MCP creation: checked " + region + " for an existing gateway in "
                            + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) + " ms");
                    return page;
                },
                inventory::proxyUrl,
                (target, region, stage) -> createForMcp(manager, target, region, stage),
                (target, gateways, active) -> addToMapping(manager, target, gateways, active),
                gatewayAdmin::hasMappingAccess);
        gatewayAdmin.enable(inventory, cleanup, creation);
    }

    private GatewayCreation.Created createForMcp(AwsIpRotatorManager manager, String target, String region, String stage) throws Exception {
        long started = System.nanoTime();
        try {
            var g = manager.createGatewayInRegionOrThrow(target, region, stage);
            logging.logToOutput("MCP creation: created REST API " + g.apiId + " in " + g.region + " for " + target + " in "
                    + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) + " ms");
            SwingUtilities.invokeLater(() -> {
                if (!unloaded && awsManager == manager) {
                    gatewaysTableModel.addRow(new Object[]{g.apiId, g.name, g.targetUrl, g.proxyUrl, g.region, g.createdDate.toString()});
                }
            });
            return new GatewayCreation.Created(g.region, g.apiId, g.proxyUrl);
        } catch (Exception e) {
            logging.logToError("MCP creation failed in " + region + " for " + target + ": " + e.getMessage());
            throw e;
        }
    }

    // Gateways the creation job made or found for the target, each with its deployed stage URL.
    private com.google.gson.JsonObject addToMapping(AwsIpRotatorManager manager, String target,
            List<GatewayCreation.Created> gateways, java.util.function.BooleanSupplier active) {
        return UiCall.run(() -> {
            if (unloaded || awsManager != manager || !active.getAsBoolean()) throw new IllegalStateException("Session changed.");
            var m = MappingAddition.add(config.domainConfigs, target, gateways, config.enabled);
            String key = m.get("domain").getAsString();
            DomainConfig dc = config.domainConfigs.get(key);
            boolean listed = false;
            for (int i = 0; i < mappingsTableModel.getRowCount() && !listed; i++) {
                if (key.equals(mappingsTableModel.getValueAt(i, 0))) {
                    mappingsTableModel.setValueAt(dc.getGatewayCount(), i, 1);
                    listed = true;
                }
            }
            if (!listed) mappingsTableModel.addMapping(dc);
            saveDomainMappings();
            refreshMappingDetails.run();
            logging.logToOutput("MCP creation: added " + m.get("added").getAsInt() + " gateway(s) to mapping " + key);
            return m;
        });
    }

    private static boolean usesApi(GatewayConfig gateway, GatewayCleanup.Resource resource) {
        String prefix = resource.id() + ".execute-api." + resource.region() + ".";
        try {
            String host = java.net.URI.create(gateway.getGatewayUrl()).getHost();
            return host != null && host.regionMatches(true, 0, prefix, 0, prefix.length());
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private boolean isMapped(GatewayCleanup.Resource resource) {
        return config.domainConfigs.values().stream()
                .anyMatch(domain -> domain.getGateways().stream().anyMatch(g -> usesApi(g, resource)));
    }

    // Runs after AWS accepted the deletion: a mapping must not keep routing to an API that no longer exists.
    private com.google.gson.JsonArray removeFromMappings(GatewayCleanup.Resource resource) {
        return UiCall.run(() -> {
            var changed = new com.google.gson.JsonArray();
            for (DomainConfig dc : config.domainConfigs.values()) {
                int removed = 0;
                for (GatewayConfig g : dc.getGateways()) {
                    if (usesApi(g, resource)) {
                        dc.removeGateway(g);
                        removed++;
                    }
                }
                if (removed == 0) continue;
                for (int i = 0; i < mappingsTableModel.getRowCount(); i++) {
                    if (dc.getDomain().equals(mappingsTableModel.getValueAt(i, 0))) {
                        mappingsTableModel.setValueAt(dc.getGatewayCount(), i, 1);
                        break;
                    }
                }
                logging.logToOutput("MCP cleanup: removed deleted REST API " + resource.id() + " from mapping " + dc.getDomain());
                var m = new com.google.gson.JsonObject();
                m.addProperty("domain", dc.getDomain());
                m.addProperty("removed", removed);
                m.addProperty("gatewayCount", dc.getGatewayCount());
                m.addProperty("effective", dc.isEffective(config.enabled));
                changed.add(m);
            }
            saveDomainMappings();
            refreshMappingDetails.run();
            return changed;
        });
    }

    /**
     * Check if a stage name is in the blacklist
     */
    static boolean isStagNameBanned(String stageName) {
        if (stageName == null || stageName.trim().isEmpty()) {
            return false;
        }
        String lowerStageName = stageName.trim().toLowerCase();
        for (String banned : BANNED_STAGE_NAMES) {
            if (lowerStageName.equals(banned.toLowerCase())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Save domain mappings to Burp project file
     */
    private void saveDomainMappings() {
        try {
            PersistedObject persistedData = api.persistence().extensionData();

            // Clear existing data
            for (String key : persistedData.childObjectKeys()) {
                persistedData.deleteChildObject(key);
            }

            // Save enabled state
            persistedData.setBoolean("enabled", config.enabled);
            persistedData.setBoolean("preserveOriginalHost", config.preserveOriginalHost);

            // Save each domain configuration
            int domainIndex = 0;
            for (Map.Entry<String, DomainConfig> entry : config.domainConfigs.entrySet()) {
                String domain = entry.getKey();
                DomainConfig domainConfig = entry.getValue();

                PersistedObject domainObj = PersistedObject.persistedObject();
                domainObj.setString("domain", domain);
                domainObj.setString("strategy", domainConfig.getStrategy().name());
                domainObj.setBoolean("enabled", domainConfig.isEnabled());

                // Save gateways for this domain
                List<GatewayConfig> gateways = domainConfig.getGateways();
                for (int i = 0; i < gateways.size(); i++) {
                    GatewayConfig gateway = gateways.get(i);
                    PersistedObject gatewayObj = PersistedObject.persistedObject();
                    gatewayObj.setString("url", gateway.getGatewayUrl());
                    gatewayObj.setString("region", gateway.getRegion());
                    gatewayObj.setInteger("weight", gateway.getWeight());
                    domainObj.setChildObject("gateway_" + i, gatewayObj);
                }

                persistedData.setChildObject("domain_" + domainIndex, domainObj);
                domainIndex++;
            }

            logging.logToOutput("Domain mappings saved to project file");
        } catch (Exception e) {
            logging.logToError("Failed to save domain mappings: " + e.getMessage());
        }
    }

    /**
     * Load domain mappings from Burp project file
     */
    private void loadDomainMappings() {
        try {
            PersistedObject persistedData = api.persistence().extensionData();

            // Load enabled state
            Boolean enabled = persistedData.getBoolean("enabled");
            if (enabled != null) {
                config.enabled = enabled;
            }

            Boolean preserveOriginalHost = persistedData.getBoolean("preserveOriginalHost");
            if (preserveOriginalHost != null) {
                config.preserveOriginalHost = preserveOriginalHost;
            }

            // Load domain configurations
            config.domainConfigs.clear();
            for (String domainKey : persistedData.childObjectKeys()) {
                if (!domainKey.startsWith("domain_")) {
                    continue;
                }

                PersistedObject domainObj = persistedData.getChildObject(domainKey);
                String domain = domainObj.getString("domain");
                String strategyName = domainObj.getString("strategy");

                if (domain == null) {
                    continue;
                }

                DomainConfig domainConfig = new DomainConfig(domain);
                domainConfig.setEnabled(MappingPreference.read(domainObj));

                // Set rotation strategy
                if (strategyName != null) {
                    try {
                        domainConfig.setStrategy(DomainConfig.RotationStrategy.valueOf(strategyName));
                    } catch (IllegalArgumentException e) {
                        // Use default strategy if invalid
                    }
                }

                // Load gateways for this domain
                for (String gatewayKey : domainObj.childObjectKeys()) {
                    if (!gatewayKey.startsWith("gateway_")) {
                        continue;
                    }

                    PersistedObject gatewayObj = domainObj.getChildObject(gatewayKey);
                    String url = gatewayObj.getString("url");
                    String region = gatewayObj.getString("region");
                    Integer weight = gatewayObj.getInteger("weight");

                    if (url != null && region != null) {
                        GatewayConfig gateway = new GatewayConfig(url, region, weight != null ? weight : 100);
                        domainConfig.addGateway(gateway);
                    }
                }

                config.domainConfigs.put(domain, domainConfig);
            }

            if (!config.domainConfigs.isEmpty()) {
                logging.logToOutput("Loaded " + config.domainConfigs.size() + " domain mapping(s) from project file");
            }
        } catch (Exception e) {
            logging.logToError("Failed to load domain mappings: " + e.getMessage());
        }
    }

    /**
     * Creates the configuration UI with AWS management
     */
    private void createUI() {
        mainPanel = new JPanel(new BorderLayout(10, 10));
        mainPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // Title
        JLabel titleLabel = new JLabel("AWS IP Rotator - Multi-Region Configuration");
        titleLabel.setFont(new Font("Arial", Font.BOLD, 16));
        mainPanel.add(titleLabel, BorderLayout.NORTH);

        // Create tabbed pane
        JTabbedPane tabbedPane = new JTabbedPane();

        // Tab 1: Domain Mappings
        JPanel mappingsPanel = createMappingsPanel();
        tabbedPane.addTab("Domain Mappings", mappingsPanel);

        // Tab 2: AWS Gateway Management
        JPanel awsPanel = createAWSManagementPanel();
        tabbedPane.addTab("AWS Gateways", awsPanel);

        // Tab 3: AWS Configuration
        JPanel awsConfigPanel = createAWSConfigPanel();
        tabbedPane.addTab("AWS Configuration", awsConfigPanel);

        mainPanel.add(tabbedPane, BorderLayout.CENTER);
    }

    /**
     * Create the Domain Mappings panel with multi-region support
     */
    private JPanel createMappingsPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));

        // Top panel with enable checkbox and preserve host option
        JPanel topPanel = new JPanel(new GridLayout(0, 1, 5, 5));
        JCheckBox enabledCheckbox = new JCheckBox("✓ ENABLE IP ROTATION (Master On/Off Switch)", config.enabled);
        enabledCheckbox.setFont(enabledCheckbox.getFont().deriveFont(Font.BOLD));
        enabledCheckbox.setToolTipText("Check this box to activate IP rotation through AWS gateways. Uncheck to disable all request rewriting.");
        enabledCheckbox.addActionListener(e -> {
            config.enabled = enabledCheckbox.isSelected();
            logging.logToOutput("IP rotation " + (config.enabled ? "enabled" : "disabled"));
            saveDomainMappings();
        });
        topPanel.add(enabledCheckbox);

        JCheckBox preserveHostCheckbox = new JCheckBox("Preserve original Host in X-Original-Host header", config.preserveOriginalHost);
        preserveHostCheckbox.addActionListener(e -> {
            config.preserveOriginalHost = preserveHostCheckbox.isSelected();
            saveDomainMappings();
        });
        topPanel.add(preserveHostCheckbox);

        panel.add(topPanel, BorderLayout.NORTH);

        // Split pane: domains list on left, gateway details on right
        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        splitPane.setDividerLocation(350);

        // Left: Domains table
        JPanel domainsPanel = new JPanel(new BorderLayout(5, 5));
        domainsPanel.setBorder(BorderFactory.createTitledBorder("Configured Domains"));

        mappingsTableModel = new MappingTableModel(config.domainConfigs, (domain, enabled) -> {
            try {
                MappingPreference.write(api.persistence().extensionData(), domain, enabled);
            } catch (RuntimeException failure) {
                logging.logToError("Could not save domain mapping state; no change applied.");
                throw new IllegalStateException("Could not save domain mapping state; no change applied.", failure);
            }
        });
        JCheckBox mappingAccess = new JCheckBox("Allow MCP to list and change mappings");
        mappingAccess.setEnabled(bridgeRegistered);
        mappingAccess.addActionListener(e -> gatewayAdmin.setMappingAccess(mappingAccess.isSelected() && !unloaded
                ? new MappingAccess(config.domainConfigs, () -> config.enabled, mappingsTableModel) : null));
        topPanel.add(mappingAccess);

        JTable domainsTable = new JTable(mappingsTableModel) {
            @Override public void setValueAt(Object value, int row, int column) {
                try { super.setValueAt(value, row, column); }
                catch (IllegalStateException failure) {
                    JOptionPane.showMessageDialog(mainPanel, failure.getMessage(), "Mapping not changed", JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        domainsPanel.add(new JLabel("Unchecked: pass requests unchanged (not blocked)."), BorderLayout.NORTH);
        domainsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        domainsTable.setRowHeight(25);

        // Enable sorting on all columns
        domainsTable.setAutoCreateRowSorter(true);

        JScrollPane domainsScrollPane = new JScrollPane(domainsTable);
        domainsPanel.add(domainsScrollPane, BorderLayout.CENTER);

        // Domain management buttons
        JPanel domainButtonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton addDomainButton = new JButton("Add Domain");
        JButton removeDomainButton = new JButton("Remove Domain");
        JButton clearAllButton = new JButton("Clear All");
        domainButtonPanel.add(addDomainButton);
        domainButtonPanel.add(removeDomainButton);
        domainButtonPanel.add(clearAllButton);
        domainsPanel.add(domainButtonPanel, BorderLayout.SOUTH);

        splitPane.setLeftComponent(domainsPanel);

        // Right: Gateway details panel
        JPanel detailsPanel = new JPanel(new BorderLayout(5, 5));
        detailsPanel.setBorder(BorderFactory.createTitledBorder("Gateway Details"));

        // Gateway list
        DefaultListModel<String> gatewayListModel = new DefaultListModel<>();
        JList<String> gatewayList = new JList<>(gatewayListModel);
        gatewayList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        JScrollPane gatewayScrollPane = new JScrollPane(gatewayList);
        detailsPanel.add(gatewayScrollPane, BorderLayout.CENTER);

        // Details control panel
        JPanel controlPanel = new JPanel(new BorderLayout(5, 5));

        // Rotation strategy selector
        JPanel strategyPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        strategyPanel.add(new JLabel("Rotation Strategy:"));
        JComboBox<DomainConfig.RotationStrategy> strategyCombo = new JComboBox<>(DomainConfig.RotationStrategy.values());
        strategyPanel.add(strategyCombo);
        controlPanel.add(strategyPanel, BorderLayout.NORTH);

        // Gateway management buttons
        JPanel gatewayButtonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton addGatewayButton = new JButton("Add Gateway");
        JButton removeGatewayButton = new JButton("Remove Gateway");
        JButton editWeightButton = new JButton("Edit Weight");
        gatewayButtonPanel.add(addGatewayButton);
        gatewayButtonPanel.add(removeGatewayButton);
        gatewayButtonPanel.add(editWeightButton);
        controlPanel.add(gatewayButtonPanel, BorderLayout.SOUTH);

        detailsPanel.add(controlPanel, BorderLayout.SOUTH);

        splitPane.setRightComponent(detailsPanel);
        panel.add(splitPane, BorderLayout.CENTER);

        // Domain selection handler
        refreshMappingDetails = () -> {
            int row = MappingTableModel.selectedModelRow(domainsTable);
            if (row >= 0) {
                String domain = (String) mappingsTableModel.getValueAt(row, 0);
                DomainConfig dc = config.domainConfigs.get(domain);
                if (dc != null) {
                    updateGatewayDetails(dc, gatewayListModel, strategyCombo);
                }
            }
        };
        domainsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) refreshMappingDetails.run();
        });

        // Strategy change handler
        strategyCombo.addActionListener(e -> {
            int row = MappingTableModel.selectedModelRow(domainsTable);
            if (row >= 0) {
                String domain = (String) mappingsTableModel.getValueAt(row, 0);
                DomainConfig dc = config.domainConfigs.get(domain);
                if (dc != null) {
                    DomainConfig.RotationStrategy newStrategy = (DomainConfig.RotationStrategy) strategyCombo.getSelectedItem();
                    dc.setStrategy(newStrategy);
                    mappingsTableModel.setValueAt(newStrategy.toString(), row, 2);
                    logging.logToOutput("Changed rotation strategy for " + domain + " to " + newStrategy);
                    saveDomainMappings();
                }
            }
        });

        // Add domain button
        addDomainButton.addActionListener(e -> {
            String domain = JOptionPane.showInputDialog(mainPanel,
                "Enter domain name (e.g., api.example.com):",
                "Add Domain",
                JOptionPane.PLAIN_MESSAGE);

            if (domain != null && !domain.trim().isEmpty()) {
                domain = domain.trim();
                if (config.domainConfigs.containsKey(domain)) {
                    JOptionPane.showMessageDialog(mainPanel,
                        "Domain already exists!",
                        "Duplicate Domain",
                        JOptionPane.WARNING_MESSAGE);
                } else {
                    DomainConfig dc = new DomainConfig(domain);
                    config.domainConfigs.put(domain, dc);
                    mappingsTableModel.addMapping(dc);
                    logging.logToOutput("Added domain: " + domain);
                    saveDomainMappings();
                }
            }
        });

        // Remove domain button
        removeDomainButton.addActionListener(e -> {
            int row = MappingTableModel.selectedModelRow(domainsTable);
            if (row >= 0) {
                String domain = (String) mappingsTableModel.getValueAt(row, 0);
                int confirm = JOptionPane.showConfirmDialog(mainPanel,
                    "Remove domain " + domain + " and all its gateways?",
                    "Confirm Remove",
                    JOptionPane.YES_NO_OPTION);

                if (confirm == JOptionPane.YES_OPTION) {
                    config.domainConfigs.remove(domain);
                    mappingsTableModel.removeRow(row);
                    gatewayListModel.clear();
                    logging.logToOutput("Removed domain: " + domain);
                    saveDomainMappings();
                }
            } else {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please select a domain to remove",
                    "No Selection",
                    JOptionPane.WARNING_MESSAGE);
            }
        });

        // Clear all button
        clearAllButton.addActionListener(e -> {
            if (!config.domainConfigs.isEmpty()) {
                int confirm = JOptionPane.showConfirmDialog(mainPanel,
                    "Remove all domains and gateways?",
                    "Confirm Clear",
                    JOptionPane.YES_NO_OPTION);

                if (confirm == JOptionPane.YES_OPTION) {
                    config.domainConfigs.clear();
                    mappingsTableModel.setRowCount(0);
                    gatewayListModel.clear();
                    logging.logToOutput("Cleared all domain configurations");
                    saveDomainMappings();
                }
            }
        });

        // Add gateway button
        addGatewayButton.addActionListener(e -> {
            int row = MappingTableModel.selectedModelRow(domainsTable);
            if (row >= 0) {
                String domain = (String) mappingsTableModel.getValueAt(row, 0);
                DomainConfig dc = config.domainConfigs.get(domain);
                addGatewayToDomain(dc, domainsTable, row, gatewayListModel);
            } else {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please select a domain first",
                    "No Domain Selected",
                    JOptionPane.WARNING_MESSAGE);
            }
        });

        // Remove gateway button
        removeGatewayButton.addActionListener(e -> {
            int row = MappingTableModel.selectedModelRow(domainsTable);
            int gatewayIndex = gatewayList.getSelectedIndex();
            if (row >= 0 && gatewayIndex >= 0) {
                String domain = (String) mappingsTableModel.getValueAt(row, 0);
                DomainConfig dc = config.domainConfigs.get(domain);
                if (dc != null) {
                    List<GatewayConfig> gateways = dc.getGateways();
                    if (gatewayIndex < gateways.size()) {
                        GatewayConfig gateway = gateways.get(gatewayIndex);
                        dc.removeGateway(gateway);
                        gatewayListModel.remove(gatewayIndex);
                        mappingsTableModel.setValueAt(dc.getGatewayCount(), row, 1);
                        logging.logToOutput("Removed gateway from " + domain + ": " + gateway.getGatewayUrl());
                        saveDomainMappings();
                    }
                }
            } else {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please select a domain and gateway to remove",
                    "No Selection",
                    JOptionPane.WARNING_MESSAGE);
            }
        });

        // Edit weight button
        editWeightButton.addActionListener(e -> {
            int row = MappingTableModel.selectedModelRow(domainsTable);
            int gatewayIndex = gatewayList.getSelectedIndex();
            if (row >= 0 && gatewayIndex >= 0) {
                String domain = (String) mappingsTableModel.getValueAt(row, 0);
                DomainConfig dc = config.domainConfigs.get(domain);
                if (dc != null) {
                    List<GatewayConfig> gateways = dc.getGateways();
                    if (gatewayIndex < gateways.size()) {
                        editGatewayWeight(dc, gatewayIndex, gatewayListModel);
                    }
                }
            } else {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please select a gateway to edit weight",
                    "No Selection",
                    JOptionPane.WARNING_MESSAGE);
            }
        });

        return panel;
    }

    /**
     * Update gateway details panel for selected domain
     */
    private void updateGatewayDetails(DomainConfig dc, DefaultListModel<String> gatewayListModel,
                                      JComboBox<DomainConfig.RotationStrategy> strategyCombo) {
        gatewayListModel.clear();
        for (GatewayConfig gateway : dc.getGateways()) {
            gatewayListModel.addElement(String.format("%s (%s) [weight: %d%%]",
                gateway.getGatewayUrl(), gateway.getRegion(), gateway.getWeight()));
        }
        strategyCombo.setSelectedItem(dc.getStrategy());
    }

    /**
     * Add a gateway to a domain
     */
    private void addGatewayToDomain(DomainConfig dc, JTable domainsTable, int row,
                                    DefaultListModel<String> gatewayListModel) {
        String gatewayUrl = JOptionPane.showInputDialog(mainPanel,
            "Enter AWS IP Rotator Gateway URL:",
            "Add Gateway",
            JOptionPane.PLAIN_MESSAGE);

        if (gatewayUrl != null && !gatewayUrl.trim().isEmpty()) {
            gatewayUrl = gatewayUrl.trim();

            // Extract region from URL (e.g., us-east-1 from execute-api.us-east-1.amazonaws.com)
            String region = extractRegionFromUrl(gatewayUrl);

            try {
                new URL(gatewayUrl);
                GatewayConfig gateway = new GatewayConfig(gatewayUrl, region);
                dc.addGateway(gateway);
                mappingsTableModel.setValueAt(dc.getGatewayCount(), row, 1);
                gatewayListModel.addElement(String.format("%s (%s) [weight: %d%%]",
                    gateway.getGatewayUrl(), gateway.getRegion(), gateway.getWeight()));
                logging.logToOutput("Added gateway to " + dc.getDomain() + ": " + gatewayUrl + " (region: " + region + ")");
                saveDomainMappings();
            } catch (MalformedURLException ex) {
                JOptionPane.showMessageDialog(mainPanel,
                    "Invalid URL format!",
                    "Error",
                    JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    /**
     * Edit gateway weight
     */
    private void editGatewayWeight(DomainConfig dc, int gatewayIndex, DefaultListModel<String> gatewayListModel) {
        List<GatewayConfig> gateways = dc.getGateways();
        GatewayConfig oldGateway = gateways.get(gatewayIndex);

        String weightStr = JOptionPane.showInputDialog(mainPanel,
            "Enter weight (1-100):",
            "Edit Gateway Weight",
            JOptionPane.PLAIN_MESSAGE);

        if (weightStr != null && !weightStr.trim().isEmpty()) {
            try {
                int weight = Integer.parseInt(weightStr.trim());
                if (weight < 1 || weight > 100) {
                    throw new NumberFormatException();
                }

                // Remove old and add new with updated weight
                dc.removeGateway(oldGateway);
                GatewayConfig newGateway = new GatewayConfig(oldGateway.getGatewayUrl(),
                    oldGateway.getRegion(), weight);
                dc.addGateway(newGateway);

                // Update display
                gatewayListModel.set(gatewayIndex, String.format("%s (%s) [weight: %d%%]",
                    newGateway.getGatewayUrl(), newGateway.getRegion(), newGateway.getWeight()));

                logging.logToOutput("Updated gateway weight for " + dc.getDomain() + ": " + oldGateway.getGatewayUrl() + " to " + weight + "%");
                saveDomainMappings();
            } catch (NumberFormatException ex) {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please enter a valid number between 1 and 100",
                    "Invalid Weight",
                    JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    /**
     * Extract AWS region from gateway URL
     */
    private String extractRegionFromUrl(String url) {
        try {
            URL urlObj = new URL(url);
            String host = urlObj.getHost();
            // Format: xxx.execute-api.REGION.amazonaws.com
            String[] parts = host.split("\\.");
            if (parts.length >= 4 && parts[1].equals("execute-api")) {
                return parts[2];
            }
        } catch (Exception e) {
            // Ignore
        }
        return "unknown";
    }

    /**
     * Create the AWS Gateway Management panel
     */
    private JPanel createAWSManagementPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));

        // Gateway list table
        String[] columnNames = {"API ID", "Name", "Target URL", "Proxy URL", "Region", "Created"};
        gatewaysTableModel = new DefaultTableModel(columnNames, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        JTable gatewaysTable = new JTable(gatewaysTableModel);
        gatewaysTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        gatewaysTable.setRowHeight(25);
        gatewaysTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        gatewaysTable.getColumnModel().getColumn(0).setPreferredWidth(150);
        gatewaysTable.getColumnModel().getColumn(1).setPreferredWidth(150);
        gatewaysTable.getColumnModel().getColumn(2).setPreferredWidth(200);
        gatewaysTable.getColumnModel().getColumn(3).setPreferredWidth(300);
        gatewaysTable.getColumnModel().getColumn(4).setPreferredWidth(100);
        gatewaysTable.getColumnModel().getColumn(5).setPreferredWidth(150);

        // Enable sorting on all columns
        gatewaysTable.setAutoCreateRowSorter(true);

        JScrollPane tableScrollPane = new JScrollPane(gatewaysTable);
        tableScrollPane.setBorder(BorderFactory.createTitledBorder("AWS API Gateways"));
        panel.add(tableScrollPane, BorderLayout.CENTER);

        // Button panel
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));

        refreshButton = new JButton("Refresh List");
        refreshButton.addActionListener(e -> refreshGatewayList());
        buttonPanel.add(refreshButton);

        JButton createButton = new JButton("Create Gateway");
        createButton.addActionListener(e -> createGateway());
        buttonPanel.add(createButton);

        JButton useButton = new JButton("Use Selected");
        useButton.setToolTipText("Add selected gateway(s) to domain mappings");
        useButton.addActionListener(e -> {
            int[] selectedRows = gatewaysTable.getSelectedRows();
            if (selectedRows.length > 0) {
                int addedCount = 0;
                for (int viewRow : selectedRows) {
                    // Convert view row to model row (important when table is sorted)
                    int modelRow = gatewaysTable.convertRowIndexToModel(viewRow);
                    String targetUrl = (String) gatewaysTableModel.getValueAt(modelRow, 2);
                    String proxyUrl = (String) gatewaysTableModel.getValueAt(modelRow, 3);
                    useGatewayForMapping(targetUrl, proxyUrl);
                    addedCount++;
                }

                // Show single success message for all added gateways
                String message = addedCount == 1
                    ? "Added 1 gateway to domain mappings"
                    : String.format("Added %d gateways to domain mappings", addedCount);
                JOptionPane.showMessageDialog(mainPanel,
                    message,
                    "Success",
                    JOptionPane.INFORMATION_MESSAGE);
            } else {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please select at least one gateway to use",
                    "No Selection",
                    JOptionPane.WARNING_MESSAGE);
            }
        });
        buttonPanel.add(useButton);

        JButton updateButton = new JButton("Update Gateway");
        updateButton.addActionListener(e -> {
            int viewRow = gatewaysTable.getSelectedRow();
            if (viewRow >= 0) {
                // Convert view row to model row (important when table is sorted)
                int modelRow = gatewaysTable.convertRowIndexToModel(viewRow);
                String apiId = (String) gatewaysTableModel.getValueAt(modelRow, 0);
                updateGateway(apiId);
            } else {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please select a gateway to update",
                    "No Selection",
                    JOptionPane.WARNING_MESSAGE);
            }
        });
        buttonPanel.add(updateButton);

        deleteButton = new JButton("Delete Gateway");
        deleteButton.addActionListener(e -> {
            int[] selectedRows = gatewaysTable.getSelectedRows();
            if (selectedRows.length > 0) {
                // Confirm deletion
                String message = selectedRows.length == 1
                    ? "Delete the selected gateway?\n\nThis will permanently delete the API Gateway from AWS."
                    : String.format("Delete %d selected gateways?\n\nThis will permanently delete all API Gateways from AWS.", selectedRows.length);

                int confirm = JOptionPane.showConfirmDialog(mainPanel,
                    message,
                    "Confirm Delete",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.WARNING_MESSAGE);

                if (confirm == JOptionPane.YES_OPTION) {
                    logging.logToOutput("Deleting " + selectedRows.length + " gateway(s) (parallel execution)...");

                    // Collect gateway info before deletion
                    List<Map<String, String>> gatewaysToDelete = new ArrayList<>();
                    for (int i = 0; i < selectedRows.length; i++) {
                        int viewRow = selectedRows[i];
                        int modelRow = gatewaysTable.convertRowIndexToModel(viewRow);

                        Map<String, String> gatewayInfo = new HashMap<>();
                        gatewayInfo.put("apiId", (String) gatewaysTableModel.getValueAt(modelRow, 0));
                        gatewayInfo.put("name", (String) gatewaysTableModel.getValueAt(modelRow, 1));
                        gatewayInfo.put("region", (String) gatewaysTableModel.getValueAt(modelRow, 4));
                        gatewayInfo.put("modelRow", String.valueOf(modelRow));
                        gatewaysToDelete.add(gatewayInfo);
                    }

                    // Disable controls while the parallel deletion runs
                    setGatewayButtonsEnabled(false);

                    final int totalToDelete = gatewaysToDelete.size();

                    // Use SwingWorker to delete gateways in background. Rows are removed from the
                    // table as each delete succeeds (incremental UI); failures keep the real AWS
                    // error message.
                    SwingWorker<List<String>, Void> worker = new SwingWorker<>() {
                        @Override
                        protected List<String> doInBackground() {
                            List<String> failures = Collections.synchronizedList(new ArrayList<>());

                            // Create executor service for parallel execution
                            ExecutorService executor = Executors.newFixedThreadPool(Math.min(totalToDelete, 8));
                            List<CompletableFuture<Void>> futures = new ArrayList<>();

                            for (Map<String, String> gateway : gatewaysToDelete) {
                                CompletableFuture<Void> future = CompletableFuture.runAsync(() -> {
                                    String apiId = gateway.get("apiId");
                                    String name = gateway.get("name");
                                    String region = gateway.get("region");

                                    try {
                                        if (awsManager == null) {
                                            throw new IllegalStateException("AWS manager not initialized");
                                        }
                                        awsManager.deleteGatewayInRegionOrThrow(apiId, region);
                                        logging.logToOutput("Deleted gateway: " + apiId + " in region " + region);
                                        // Remove this row from the table immediately on the EDT
                                        SwingUtilities.invokeLater(() -> removeGatewayRow(apiId));
                                    } catch (Exception e) {
                                        failures.add(name + " (" + apiId + ") - " + region + ": " + e.getMessage());
                                        logging.logToError("Failed to delete gateway " + apiId + " in region " + region + ": " + e.getMessage());
                                    }
                                }, executor);

                                futures.add(future);
                            }

                            // Wait for all to complete
                            try {
                                CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();
                            } catch (Exception e) {
                                logging.logToError("Error during parallel gateway deletion: " + e.getMessage());
                            } finally {
                                executor.shutdown();
                            }

                            return failures;
                        }

                        @Override
                        protected void done() {
                            try {
                                List<String> failures = get();
                                int failureCount = failures.size();
                                int successCount = totalToDelete - failureCount;

                                // Show summary
                                if (totalToDelete > 1 || failureCount > 0) {
                                    String title = (failureCount == 0) ? "Success" : "Partial Success";
                                    int messageType = (failureCount == 0) ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE;
                                    StringBuilder summary = new StringBuilder(String.format("Deletion complete:\n\nSuccess: %d | Failed: %d", successCount, failureCount));
                                    if (failureCount > 0) {
                                        summary.append("\n\nFailed deletions:\n");
                                        for (String failure : failures) {
                                            summary.append("✗ ").append(failure).append("\n");
                                        }
                                    }
                                    JOptionPane.showMessageDialog(mainPanel, summary.toString(), title, messageType);
                                }

                                logging.logToOutput("Gateway deletion complete: " + successCount + " succeeded, " + failureCount + " failed");

                            } catch (Exception ex) {
                                logging.logToError("Failed to process gateway deletion results: " + ex.getMessage());
                                JOptionPane.showMessageDialog(mainPanel,
                                    "Failed to delete gateways: " + ex.getMessage(),
                                    "Error",
                                    JOptionPane.ERROR_MESSAGE);
                            } finally {
                                setGatewayButtonsEnabled(true);
                            }
                        }
                    };

                    worker.execute();
                }
            } else {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please select at least one gateway to delete",
                    "No Selection",
                    JOptionPane.WARNING_MESSAGE);
            }
        });
        buttonPanel.add(deleteButton);

        panel.add(buttonPanel, BorderLayout.SOUTH);

        return panel;
    }

    /**
     * Create the AWS Configuration panel
     */
    private JPanel createAWSConfigPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(5, 5, 5, 5);

        // Auth method selection
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 2;
        panel.add(new JLabel("AWS Authentication Method:"), gbc);

        gbc.gridy = 1;
        JComboBox<String> authMethodCombo = new JComboBox<>(new String[]{
            "Default Credentials (Environment/Config)",
            "AWS Profile",
            "Access Key & Secret"
        });
        panel.add(authMethodCombo, gbc);

        // Profile name
        gbc.gridy = 2;
        gbc.gridwidth = 1;
        gbc.weightx = 0.3;
        JLabel profileLabel = new JLabel("Profile Name:");
        panel.add(profileLabel, gbc);

        gbc.gridx = 1;
        gbc.weightx = 0.7;
        JTextField profileField = new JTextField();
        panel.add(profileField, gbc);

        // Access Key
        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.weightx = 0.3;
        JLabel accessKeyLabel = new JLabel("Access Key:");
        panel.add(accessKeyLabel, gbc);

        gbc.gridx = 1;
        gbc.weightx = 0.7;
        JTextField accessKeyField = new JTextField();
        panel.add(accessKeyField, gbc);

        // Secret Key
        gbc.gridx = 0;
        gbc.gridy = 4;
        gbc.weightx = 0.3;
        JLabel secretKeyLabel = new JLabel("Secret Key:");
        panel.add(secretKeyLabel, gbc);

        gbc.gridx = 1;
        gbc.weightx = 0.7;
        JPasswordField secretKeyField = new JPasswordField();
        panel.add(secretKeyField, gbc);

        // Region
        gbc.gridx = 0;
        gbc.gridy = 5;
        gbc.weightx = 0.3;
        panel.add(new JLabel("AWS Region:"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 0.7;
        JComboBox<String> regionCombo = new JComboBox<>(new String[]{
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "eu-west-1", "eu-west-2", "eu-central-1",
            "ap-southeast-1", "ap-southeast-2", "ap-northeast-1"
        });
        panel.add(regionCombo, gbc);

        // Initial field states
        profileLabel.setEnabled(false);
        profileField.setEnabled(false);
        accessKeyLabel.setEnabled(false);
        accessKeyField.setEnabled(false);
        secretKeyLabel.setEnabled(false);
        secretKeyField.setEnabled(false);

        // Auth method change handler
        authMethodCombo.addActionListener(e -> {
            int selected = authMethodCombo.getSelectedIndex();
            profileLabel.setEnabled(selected == 1);
            profileField.setEnabled(selected == 1);
            accessKeyLabel.setEnabled(selected == 2);
            accessKeyField.setEnabled(selected == 2);
            secretKeyLabel.setEnabled(selected == 2);
            secretKeyField.setEnabled(selected == 2);
        });

        // Test connection button
        gbc.gridx = 0;
        gbc.gridy = 6;
        gbc.gridwidth = 2;
        gbc.anchor = GridBagConstraints.CENTER;
        JButton connectButton = new JButton("Test Connection to AWS");
        connectButton.addActionListener(e -> {
            gatewayAdmin.disable();
            allowMcp.setSelected(false);
            allowMcp.setEnabled(false);
            awsManager = null;
            AwsIpRotatorManager candidate = new AwsIpRotatorManager();
            boolean success = false;
            int authMethod = authMethodCombo.getSelectedIndex();
            String region = (String) regionCombo.getSelectedItem();

            switch (authMethod) {
                case 0: // Default
                    success = candidate.initializeWithDefaultCredentials(region);
                    break;
                case 1: // Profile
                    String profile = profileField.getText().trim();
                    if (profile.isEmpty()) {
                        JOptionPane.showMessageDialog(mainPanel,
                            "Please enter a profile name",
                            "Error",
                            JOptionPane.ERROR_MESSAGE);
                        return;
                    }
                    success = candidate.initializeWithProfile(profile, region);
                    break;
                case 2: // Keys
                    String accessKey = accessKeyField.getText().trim();
                    String secretKey = new String(secretKeyField.getPassword()).trim();
                    if (accessKey.isEmpty() || secretKey.isEmpty()) {
                        JOptionPane.showMessageDialog(mainPanel,
                            "Please enter both access key and secret key",
                            "Error",
                            JOptionPane.ERROR_MESSAGE);
                        return;
                    }
                    success = candidate.initializeWithCredentials(accessKey, secretKey, region);
                    break;
            }

            if (success) {
                awsManager = candidate;
                allowMcp.setEnabled(bridgeRegistered && !unloaded);
                logging.logToOutput("Successfully connected to AWS in region: " + region);
                JOptionPane.showMessageDialog(mainPanel,
                    "Successfully connected to AWS!",
                    "Success",
                    JOptionPane.INFORMATION_MESSAGE);
            } else {
                logging.logToError("Failed to connect to AWS: " + candidate.getLastError());
                JOptionPane.showMessageDialog(mainPanel,
                    "Failed to connect: " + candidate.getLastError(),
                    "Error",
                    JOptionPane.ERROR_MESSAGE);
            }
        });
        panel.add(connectButton, gbc);

        gbc.gridy = 7;
        allowMcp = new JCheckBox("Allow MCP gateway inventory, creation and cleanup");
        allowMcp.setEnabled(false);
        allowMcp.addActionListener(e -> {
            if (allowMcp.isSelected() && awsManager != null && !unloaded) enableGatewayAdministration(awsManager);
            else gatewayAdmin.disable();
        });
        panel.add(allowMcp, gbc);

        // Instructions
        gbc.gridy = 8;
        gbc.gridwidth = 2;
        gbc.fill = GridBagConstraints.BOTH;
        gbc.weighty = 1.0;

        JTextArea instructions = new JTextArea();
        instructions.setEditable(false);
        instructions.setWrapStyleWord(true);
        instructions.setLineWrap(true);
        instructions.setBackground(panel.getBackground());
        instructions.setText(
            "\nAWS Configuration Instructions:\n\n" +
            "1. Select your authentication method:\n" +
            "   - Default: Uses credentials from ~/.aws/credentials or environment\n" +
            "   - AWS Profile: Uses a named profile from ~/.aws/credentials\n" +
            "   - Access Key: Provide explicit AWS credentials\n\n" +
            "2. Select your AWS region (used for connection testing only)\n" +
            "   Note: The extension queries ALL regions when listing/managing gateways\n\n" +
            "3. Click 'Test Connection to AWS' to verify your credentials\n" +
            "   Note: Credentials are not stored, only tested\n\n" +
            "4. Go to the 'AWS Gateways' tab to manage AWS IP Rotator gateways\n" +
            "   - 'Refresh List' shows gateways from ALL AWS regions\n" +
            "   - 'Create Gateway' lets you create in single or multiple regions\n\n" +
            "Note: Ensure your AWS IAM user has API Gateway permissions:\n" +
            "- apigateway:*\n" +
            "- execute-api:Invoke"
        );

        JScrollPane scrollPane = new JScrollPane(instructions);
        scrollPane.setBorder(BorderFactory.createTitledBorder("Instructions"));
        panel.add(scrollPane, gbc);

        return panel;
    }

    /**
     * Refresh the AWS gateway list in background thread to avoid freezing UI
     */
    private void refreshGatewayList() {
        if (awsManager == null) {
            JOptionPane.showMessageDialog(mainPanel,
                "Please configure AWS credentials first in the 'AWS Configuration' tab",
                "Not Connected",
                JOptionPane.WARNING_MESSAGE);
            return;
        }

        // Show progress message
        logging.logToOutput("Refreshing gateway list across all AWS regions (results stream in per region)...");

        // Clear table and disable controls while loading
        gatewaysTableModel.setRowCount(0);
        setGatewayButtonsEnabled(false);

        // Use SwingWorker to query in background thread; each region's results are streamed into
        // the table as soon as that region returns, so the UI never blocks on all regions.
        SwingWorker<Integer, Void> worker = new SwingWorker<>() {
            @Override
            protected Integer doInBackground() {
                return awsManager.listGatewaysAllRegionsStreaming((region, gateways) ->
                    SwingUtilities.invokeLater(() -> {
                        for (AwsIpRotatorManager.AwsIpRotatorGateway gateway : gateways) {
                            gatewaysTableModel.addRow(new Object[]{
                                gateway.apiId,
                                gateway.name,
                                gateway.targetUrl,
                                gateway.proxyUrl,
                                gateway.region,
                                gateway.createdDate.toString()
                            });
                        }
                    }));
            }

            @Override
            protected void done() {
                try {
                    int total = get();
                    logging.logToOutput("Refreshed gateway list: " + total + " gateways found across all regions");
                } catch (Exception ex) {
                    logging.logToError("Failed to refresh gateway list: " + ex.getMessage());
                    JOptionPane.showMessageDialog(mainPanel,
                        "Failed to refresh gateway list: " + ex.getMessage(),
                        "Error",
                        JOptionPane.ERROR_MESSAGE);
                } finally {
                    setGatewayButtonsEnabled(true);
                }
            }
        };

        worker.execute();
    }

    /** Enable/disable the gateway list action buttons (used during async refresh/delete). */
    private void setGatewayButtonsEnabled(boolean enabled) {
        if (refreshButton != null) refreshButton.setEnabled(enabled);
        if (deleteButton != null) deleteButton.setEnabled(enabled);
    }

    /** Remove the table row for the given API id, if present. Must be called on the EDT. */
    private void removeGatewayRow(String apiId) { removeGatewayRow(null, apiId); }

    private void removeGatewayRow(String region, String apiId) {
        for (int row = 0; row < gatewaysTableModel.getRowCount(); row++) {
            if (apiId.equals(gatewaysTableModel.getValueAt(row, 0)) && (region == null || region.equals(gatewaysTableModel.getValueAt(row, 4)))) {
                gatewaysTableModel.removeRow(row);
                break;
            }
        }
    }

    /**
     * Create a new gateway
     */
    private void createGateway() {
        if (awsManager == null) {
            JOptionPane.showMessageDialog(mainPanel,
                "Please configure AWS credentials first in the 'AWS Configuration' tab",
                "Not Connected",
                JOptionPane.WARNING_MESSAGE);
            return;
        }

        var manager = awsManager;
        // Show custom dialog for gateway creation
        GatewayCreationDialog dialog = new GatewayCreationDialog(mainPanel);
        dialog.setVisible(true);

        if (dialog.isConfirmed()) {
            String targetUrl = dialog.getTargetUrl().trim();
            String stageName = dialog.getStageName();
            List<String> selectedRegions = dialog.getSelectedRegions();

            if (selectedRegions.isEmpty()) {
                JOptionPane.showMessageDialog(mainPanel,
                    "Please select at least one region",
                    "No Region Selected",
                    JOptionPane.WARNING_MESSAGE);
                return;
            }

            try {
                new URL(targetUrl);

                logging.logToOutput("Creating gateways in " + selectedRegions.size() + " region(s) (parallel execution)...");

                // Use SwingWorker to create gateways in background
                SwingWorker<Map<String, Object>, Void> worker = new SwingWorker<>() {
                    @Override
                    protected Map<String, Object> doInBackground() {
                        Map<String, Object> result = new HashMap<>();
                        List<AwsIpRotatorManager.AwsIpRotatorGateway> successGateways = Collections.synchronizedList(new ArrayList<>());
                        List<String> failures = Collections.synchronizedList(new ArrayList<>());

                        // Create executor service for parallel execution
                        ExecutorService executor = Executors.newFixedThreadPool(Math.min(selectedRegions.size(), 10));
                        List<CompletableFuture<Void>> futures = new ArrayList<>();

                        for (String region : selectedRegions) {
                            CompletableFuture<Void> future = CompletableFuture.runAsync(() -> {
                                try {
                                    logging.logToOutput("Creating AWS IP Rotator gateway for: " + targetUrl + " in region: " + region + " with stage: " + stageName);

                                    AwsIpRotatorManager.AwsIpRotatorGateway gateway = manager.createGatewayInRegion(targetUrl, region, stageName);

                                    if (gateway != null) {
                                        successGateways.add(gateway);
                                        logging.logToOutput("Created gateway: " + gateway.apiId + " in " + region);
                                    } else {
                                        failures.add(region + ": " + manager.getLastError());
                                        logging.logToError("Failed to create gateway in " + region + ": " + manager.getLastError());
                                    }
                                } catch (Exception e) {
                                    failures.add(region + ": " + e.getMessage());
                                    logging.logToError("Exception creating gateway in " + region + ": " + e.getMessage());
                                }
                            }, executor);

                            futures.add(future);
                        }

                        // Wait for all to complete
                        try {
                            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();
                        } catch (Exception e) {
                            logging.logToError("Error during parallel gateway creation: " + e.getMessage());
                        } finally {
                            executor.shutdown();
                        }

                        result.put("success", successGateways);
                        result.put("failures", failures);
                        return result;
                    }

                    @Override
                    protected void done() {
                        try {
                            Map<String, Object> result = get();
                            if (unloaded || awsManager != manager) return;
                            @SuppressWarnings("unchecked")
                            List<AwsIpRotatorManager.AwsIpRotatorGateway> successGateways = (List<AwsIpRotatorManager.AwsIpRotatorGateway>) result.get("success");
                            @SuppressWarnings("unchecked")
                            List<String> failures = (List<String>) result.get("failures");

                            // Add successful gateways to table
                            for (AwsIpRotatorManager.AwsIpRotatorGateway gateway : successGateways) {
                                gatewaysTableModel.addRow(new Object[]{
                                    gateway.apiId,
                                    gateway.name,
                                    gateway.targetUrl,
                                    gateway.proxyUrl,
                                    gateway.region,
                                    gateway.createdDate.toString()
                                });
                            }

                            // Build summary message
                            StringBuilder resultMessage = new StringBuilder();
                            for (AwsIpRotatorManager.AwsIpRotatorGateway gateway : successGateways) {
                                resultMessage.append("✓ ").append(gateway.region).append(": ").append(gateway.apiId).append("\n");
                            }
                            for (String failure : failures) {
                                resultMessage.append("✗ ").append(failure).append("\n");
                            }

                            int successCount = successGateways.size();
                            int failureCount = failures.size();

                            String title = (failureCount == 0) ? "Success" : "Partial Success";
                            int messageType = (failureCount == 0) ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE;

                            JOptionPane.showMessageDialog(mainPanel,
                                String.format("Gateway creation complete:\n\n%s\nSuccess: %d | Failed: %d",
                                    resultMessage.toString(), successCount, failureCount),
                                title,
                                messageType);

                            logging.logToOutput("Gateway creation complete: " + successCount + " succeeded, " + failureCount + " failed");

                        } catch (Exception ex) {
                            logging.logToError("Failed to process gateway creation results: " + ex.getMessage());
                            JOptionPane.showMessageDialog(mainPanel,
                                "Failed to create gateways: " + ex.getMessage(),
                                "Error",
                                JOptionPane.ERROR_MESSAGE);
                        }
                    }
                };

                worker.execute();

            } catch (MalformedURLException ex) {
                JOptionPane.showMessageDialog(mainPanel,
                    "Invalid URL format!",
                    "Error",
                    JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    /**
     * Custom dialog for gateway creation with region selection
     */
    private static class GatewayCreationDialog extends JDialog {
        private JTextField urlField;
        private JTextField stageNameField;
        private JCheckBox multiRegionCheckbox;
        private JComboBox<String> singleRegionCombo;
        private JPanel regionSelectionPanel;
        private Map<String, JCheckBox> regionCheckboxes;
        private boolean confirmed = false;

        // Common AWS regions
        private static final String[] COMMON_REGIONS = {
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
            "ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2",
            "ca-central-1", "sa-east-1"
        };

        public GatewayCreationDialog(JPanel parent) {
            super(SwingUtilities.getWindowAncestor(parent), "Create AWS IP Rotator Gateway", Dialog.ModalityType.APPLICATION_MODAL);

            regionCheckboxes = new HashMap<>();
            initComponents();
            pack();
            setLocationRelativeTo(parent);
        }

        private void initComponents() {
            setLayout(new BorderLayout(10, 10));

            JPanel contentPanel = new JPanel(new GridBagLayout());
            contentPanel.setBorder(BorderFactory.createEmptyBorder(15, 15, 15, 15));
            GridBagConstraints gbc = new GridBagConstraints();
            gbc.fill = GridBagConstraints.HORIZONTAL;
            gbc.insets = new Insets(5, 5, 5, 5);

            // Target URL
            gbc.gridx = 0; gbc.gridy = 0; gbc.gridwidth = 1;
            contentPanel.add(new JLabel("Target URL:"), gbc);

            urlField = new JTextField(40);
            gbc.gridx = 1; gbc.gridy = 0; gbc.gridwidth = 2;
            contentPanel.add(urlField, gbc);

            // Stage Name
            gbc.gridx = 0; gbc.gridy = 1; gbc.gridwidth = 1;
            contentPanel.add(new JLabel("Stage Name:"), gbc);

            stageNameField = new JTextField("v1", 20);
            stageNameField.setToolTipText("AWS API Gateway stage name (e.g., v1, v2, release, alpha)");
            gbc.gridx = 1; gbc.gridy = 1; gbc.gridwidth = 2;
            contentPanel.add(stageNameField, gbc);

            // Multi-region checkbox
            multiRegionCheckbox = new JCheckBox("Create in multiple regions");
            gbc.gridx = 0; gbc.gridy = 2; gbc.gridwidth = 3;
            contentPanel.add(multiRegionCheckbox, gbc);

            // Single region selection (shown by default)
            gbc.gridx = 0; gbc.gridy = 3; gbc.gridwidth = 1;
            contentPanel.add(new JLabel("Region:"), gbc);

            singleRegionCombo = new JComboBox<>(COMMON_REGIONS);
            singleRegionCombo.setSelectedItem("us-east-1");
            gbc.gridx = 1; gbc.gridy = 3; gbc.gridwidth = 2;
            contentPanel.add(singleRegionCombo, gbc);

            // Multi-region selection panel (hidden by default)
            regionSelectionPanel = new JPanel(new GridLayout(0, 3, 5, 5));
            regionSelectionPanel.setBorder(BorderFactory.createTitledBorder("Select Regions"));

            for (String region : COMMON_REGIONS) {
                JCheckBox cb = new JCheckBox(region);
                regionCheckboxes.put(region, cb);
                regionSelectionPanel.add(cb);
            }

            // "Select All" checkbox for multi-region
            JCheckBox selectAllCheckbox = new JCheckBox("Select All Regions");
            selectAllCheckbox.setVisible(false);
            selectAllCheckbox.addActionListener(e -> {
                boolean selected = selectAllCheckbox.isSelected();
                for (JCheckBox cb : regionCheckboxes.values()) {
                    cb.setSelected(selected);
                }
            });

            gbc.gridx = 0; gbc.gridy = 4; gbc.gridwidth = 3;
            gbc.fill = GridBagConstraints.HORIZONTAL;
            gbc.weightx = 1.0; gbc.weighty = 0;
            contentPanel.add(selectAllCheckbox, gbc);

            JScrollPane scrollPane = new JScrollPane(regionSelectionPanel);
            scrollPane.setPreferredSize(new Dimension(500, 150));
            scrollPane.setVisible(false);

            gbc.gridx = 0; gbc.gridy = 5; gbc.gridwidth = 3;
            gbc.fill = GridBagConstraints.BOTH;
            gbc.weightx = 1.0; gbc.weighty = 1.0;
            contentPanel.add(scrollPane, gbc);

            // Toggle visibility based on checkbox
            multiRegionCheckbox.addActionListener(e -> {
                boolean multiRegion = multiRegionCheckbox.isSelected();
                singleRegionCombo.setVisible(!multiRegion);
                selectAllCheckbox.setVisible(multiRegion);
                scrollPane.setVisible(multiRegion);
                pack();
            });

            add(contentPanel, BorderLayout.CENTER);

            // Buttons
            JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
            JButton createBtn = new JButton("Create");
            JButton cancelBtn = new JButton("Cancel");

            createBtn.addActionListener(e -> {
                if (urlField.getText().trim().isEmpty()) {
                    JOptionPane.showMessageDialog(this, "Please enter a target URL", "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                if (stageNameField.getText().trim().isEmpty()) {
                    JOptionPane.showMessageDialog(this, "Please enter a stage name", "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                // Validate stage name (alphanumeric, hyphens, underscores only)
                String stageName = stageNameField.getText().trim();
                if (!stageName.matches("[a-zA-Z0-9_-]+")) {
                    JOptionPane.showMessageDialog(this, "Stage name can only contain letters, numbers, hyphens, and underscores", "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                // Check if stage name is blacklisted
                if (isStagNameBanned(stageName)) {
                    JOptionPane.showMessageDialog(this,
                        "Stage name '" + stageName + "' is not allowed.\n\n" +
                        "This stage name may be flagged by security systems.\n" +
                        "Please use a neutral name like: v1, v2, v3, release, alpha, beta, etc.",
                        "Banned Stage Name",
                        JOptionPane.ERROR_MESSAGE);
                    return;
                }
                confirmed = true;
                dispose();
            });

            cancelBtn.addActionListener(e -> {
                confirmed = false;
                dispose();
            });

            buttonPanel.add(createBtn);
            buttonPanel.add(cancelBtn);
            add(buttonPanel, BorderLayout.SOUTH);
        }

        public boolean isConfirmed() {
            return confirmed;
        }

        public String getTargetUrl() {
            return urlField.getText();
        }

        public String getStageName() {
            return stageNameField.getText().trim();
        }

        public List<String> getSelectedRegions() {
            List<String> regions = new ArrayList<>();
            if (multiRegionCheckbox.isSelected()) {
                // Get all checked regions
                for (Map.Entry<String, JCheckBox> entry : regionCheckboxes.entrySet()) {
                    if (entry.getValue().isSelected()) {
                        regions.add(entry.getKey());
                    }
                }
            } else {
                // Get single selected region
                regions.add((String) singleRegionCombo.getSelectedItem());
            }
            return regions;
        }
    }

    /**
     * Modal dialog for mass gateway setup from context menu
     */
    private static class MassGatewaySetupDialog extends JDialog {
        private boolean confirmed = false;
        private JTextField stageNameField;
        private JCheckBox multiRegionCheckbox;
        private JComboBox<String> singleRegionCombo;
        private JPanel regionSelectionPanel;
        private Map<String, JCheckBox> regionCheckboxes;
        private DefaultTableModel hostTableModel;
        private List<HostInfo> allHosts;
        private Set<String> existingDomains;

        private static final String[] COMMON_REGIONS = {
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
            "ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2",
            "ca-central-1", "sa-east-1"
        };

        public MassGatewaySetupDialog(JPanel parent, List<HostInfo> hosts, Set<String> existingDomains) {
            super(SwingUtilities.getWindowAncestor(parent), "Mass Gateway Setup", Dialog.ModalityType.APPLICATION_MODAL);
            this.allHosts = hosts;
            this.existingDomains = existingDomains;
            this.regionCheckboxes = new HashMap<>();
            initComponents();
            pack();
            setMinimumSize(new Dimension(640, 520));
            setLocationRelativeTo(parent);
        }

        private void initComponents() {
            setLayout(new BorderLayout(10, 10));

            JPanel contentPanel = new JPanel(new BorderLayout(10, 10));
            contentPanel.setBorder(BorderFactory.createEmptyBorder(15, 15, 15, 15));

            // === Domain table ===
            String[] columns = {"Selected", "Domain", "Status"};
            hostTableModel = new DefaultTableModel(columns, 0) {
                @Override
                public Class<?> getColumnClass(int column) {
                    if (column == 0) return Boolean.class;
                    return String.class;
                }

                @Override
                public boolean isCellEditable(int row, int column) {
                    if (column != 0) return false;
                    // Disable checkbox for already-configured domains
                    String status = (String) getValueAt(row, 2);
                    return "New".equals(status);
                }
            };

            for (HostInfo host : allHosts) {
                boolean alreadyConfigured = existingDomains.contains(host.domain.toLowerCase());
                hostTableModel.addRow(new Object[]{
                    !alreadyConfigured,  // pre-checked for new, unchecked for existing
                    host.domain,
                    alreadyConfigured ? "Already configured" : "New"
                });
            }

            JTable hostTable = new JTable(hostTableModel);
            hostTable.setRowHeight(25);
            hostTable.getColumnModel().getColumn(0).setMaxWidth(70);
            hostTable.getColumnModel().getColumn(0).setMinWidth(70);
            hostTable.getColumnModel().getColumn(2).setMaxWidth(130);
            hostTable.getColumnModel().getColumn(2).setMinWidth(130);

            JScrollPane tableScrollPane = new JScrollPane(hostTable);
            tableScrollPane.setPreferredSize(new Dimension(600, 260));
            tableScrollPane.setBorder(BorderFactory.createTitledBorder("Domains (" + allHosts.size() + ")"));

            // Select All / Deselect All buttons
            JPanel selectButtonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
            JButton selectAllBtn = new JButton("Select All New");
            JButton deselectAllBtn = new JButton("Deselect All");
            selectAllBtn.addActionListener(e -> {
                for (int i = 0; i < hostTableModel.getRowCount(); i++) {
                    if ("New".equals(hostTableModel.getValueAt(i, 2))) {
                        hostTableModel.setValueAt(true, i, 0);
                    }
                }
            });
            deselectAllBtn.addActionListener(e -> {
                for (int i = 0; i < hostTableModel.getRowCount(); i++) {
                    if ("New".equals(hostTableModel.getValueAt(i, 2))) {
                        hostTableModel.setValueAt(false, i, 0);
                    }
                }
            });
            selectButtonPanel.add(selectAllBtn);
            selectButtonPanel.add(deselectAllBtn);

            JPanel topPanel = new JPanel(new BorderLayout());
            topPanel.add(tableScrollPane, BorderLayout.CENTER);
            topPanel.add(selectButtonPanel, BorderLayout.SOUTH);

            // === Settings panel (stage name + regions) ===
            JPanel settingsPanel = new JPanel(new GridBagLayout());
            GridBagConstraints gbc = new GridBagConstraints();
            gbc.fill = GridBagConstraints.HORIZONTAL;
            gbc.insets = new Insets(5, 5, 5, 5);

            // Stage Name
            gbc.gridx = 0; gbc.gridy = 0; gbc.gridwidth = 1;
            settingsPanel.add(new JLabel("Stage Name:"), gbc);

            stageNameField = new JTextField("v1", 20);
            stageNameField.setToolTipText("AWS API Gateway stage name (e.g., v1, v2, release, alpha)");
            gbc.gridx = 1; gbc.gridy = 0; gbc.gridwidth = 2;
            settingsPanel.add(stageNameField, gbc);

            // Multi-region checkbox
            multiRegionCheckbox = new JCheckBox("Create in multiple regions");
            gbc.gridx = 0; gbc.gridy = 1; gbc.gridwidth = 3;
            settingsPanel.add(multiRegionCheckbox, gbc);

            // Single region combo
            gbc.gridx = 0; gbc.gridy = 2; gbc.gridwidth = 1;
            settingsPanel.add(new JLabel("Region:"), gbc);

            singleRegionCombo = new JComboBox<>(COMMON_REGIONS);
            singleRegionCombo.setSelectedItem("us-east-1");
            gbc.gridx = 1; gbc.gridy = 2; gbc.gridwidth = 2;
            settingsPanel.add(singleRegionCombo, gbc);

            // Multi-region panel
            regionSelectionPanel = new JPanel(new GridLayout(0, 3, 5, 5));
            regionSelectionPanel.setBorder(BorderFactory.createTitledBorder("Select Regions"));

            for (String region : COMMON_REGIONS) {
                JCheckBox cb = new JCheckBox(region);
                regionCheckboxes.put(region, cb);
                regionSelectionPanel.add(cb);
            }

            JCheckBox selectAllRegions = new JCheckBox("Select All Regions");
            selectAllRegions.setVisible(false);
            selectAllRegions.addActionListener(e -> {
                boolean selected = selectAllRegions.isSelected();
                for (JCheckBox cb : regionCheckboxes.values()) {
                    cb.setSelected(selected);
                }
            });

            gbc.gridx = 0; gbc.gridy = 3; gbc.gridwidth = 3;
            settingsPanel.add(selectAllRegions, gbc);

            JScrollPane regionScrollPane = new JScrollPane(regionSelectionPanel);
            regionScrollPane.setPreferredSize(new Dimension(500, 150));
            regionScrollPane.setVisible(false);

            gbc.gridx = 0; gbc.gridy = 4; gbc.gridwidth = 3;
            gbc.fill = GridBagConstraints.BOTH;
            gbc.weightx = 1.0; gbc.weighty = 1.0;
            settingsPanel.add(regionScrollPane, gbc);

            multiRegionCheckbox.addActionListener(e -> {
                boolean multi = multiRegionCheckbox.isSelected();
                singleRegionCombo.setVisible(!multi);
                selectAllRegions.setVisible(multi);
                regionScrollPane.setVisible(multi);
                revalidate();
                repaint();
            });

            // Draggable vertical split: domains on top, settings/regions below. Lets the user
            // expand the domains list (it was previously capped and unresizable).
            JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, topPanel, settingsPanel);
            splitPane.setResizeWeight(0.55);
            splitPane.setOneTouchExpandable(true);
            splitPane.setContinuousLayout(true);
            contentPanel.add(splitPane, BorderLayout.CENTER);
            add(contentPanel, BorderLayout.CENTER);

            // === Buttons ===
            JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
            JButton setupBtn = new JButton("Setup");
            JButton cancelBtn = new JButton("Cancel");

            setupBtn.addActionListener(e -> {
                // Validate stage name
                String stageName = stageNameField.getText().trim();
                if (stageName.isEmpty()) {
                    JOptionPane.showMessageDialog(this, "Please enter a stage name", "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                if (!stageName.matches("[a-zA-Z0-9_-]+")) {
                    JOptionPane.showMessageDialog(this, "Stage name can only contain letters, numbers, hyphens, and underscores", "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                if (isStagNameBanned(stageName)) {
                    JOptionPane.showMessageDialog(this,
                        "Stage name '" + stageName + "' is not allowed.\n\n" +
                        "This stage name may be flagged by security systems.\n" +
                        "Please use a neutral name like: v1, v2, v3, release, alpha, beta, etc.",
                        "Banned Stage Name", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                // Validate at least one host selected
                if (getSelectedHosts().isEmpty()) {
                    JOptionPane.showMessageDialog(this, "Please select at least one domain", "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                // Validate at least one region
                if (getSelectedRegions().isEmpty()) {
                    JOptionPane.showMessageDialog(this, "Please select at least one region", "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                confirmed = true;
                dispose();
            });

            cancelBtn.addActionListener(e -> {
                confirmed = false;
                dispose();
            });

            buttonPanel.add(setupBtn);
            buttonPanel.add(cancelBtn);
            add(buttonPanel, BorderLayout.SOUTH);
        }

        public boolean isConfirmed() {
            return confirmed;
        }

        public String getStageName() {
            return stageNameField.getText().trim();
        }

        public List<HostInfo> getSelectedHosts() {
            List<HostInfo> selected = new ArrayList<>();
            for (int i = 0; i < hostTableModel.getRowCount(); i++) {
                Boolean checked = (Boolean) hostTableModel.getValueAt(i, 0);
                if (checked != null && checked) {
                    selected.add(allHosts.get(i));
                }
            }
            return selected;
        }

        public List<String> getSelectedRegions() {
            List<String> regions = new ArrayList<>();
            if (multiRegionCheckbox.isSelected()) {
                for (Map.Entry<String, JCheckBox> entry : regionCheckboxes.entrySet()) {
                    if (entry.getValue().isSelected()) {
                        regions.add(entry.getKey());
                    }
                }
            } else {
                regions.add((String) singleRegionCombo.getSelectedItem());
            }
            return regions;
        }
    }

    /**
     * Use selected gateway for domain mapping
     */
    private void useGatewayForMapping(String targetUrl, String proxyUrl) {
        try {
            URL url = new URL(targetUrl);
            String domain = url.getHost();

            // Remove trailing slash from proxyUrl if present
            if (proxyUrl.endsWith("/")) {
                proxyUrl = proxyUrl.substring(0, proxyUrl.length() - 1);
            }

            // Extract region from proxy URL
            String region = extractRegionFromUrl(proxyUrl);

            // Check if domain already exists
            DomainConfig dc = config.domainConfigs.get(domain);
            boolean isNewDomain = (dc == null);

            if (dc == null) {
                dc = new DomainConfig(domain);
                config.domainConfigs.put(domain, dc);
            }

            // Add gateway to domain
            GatewayConfig gateway = new GatewayConfig(proxyUrl, region);
            dc.addGateway(gateway);

            // Update or add to table
            if (isNewDomain) {
                mappingsTableModel.addMapping(dc);
                logging.logToOutput("Created domain " + domain + " and added gateway: " + proxyUrl + " (" + region + ")");
            } else {
                // Find and update existing row
                for (int i = 0; i < mappingsTableModel.getRowCount(); i++) {
                    if (domain.equals(mappingsTableModel.getValueAt(i, 0))) {
                        mappingsTableModel.setValueAt(dc.getGatewayCount(), i, 1);
                        break;
                    }
                }
                logging.logToOutput("Added gateway to existing domain " + domain + ": " + proxyUrl + " (" + region + ")");
            }

            saveDomainMappings();
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(mainPanel,
                "Failed to add gateway: " + ex.getMessage(),
                "Error",
                JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Add domains from a list of HttpRequestResponse items (used by context menu).
     * Extracts unique hosts, detects protocol/port, and launches mass gateway setup.
     */
    private void createGatewaysFromRequestResponses(List<HttpRequestResponse> items) {
        // Extract unique hosts with protocol and port info
        // Key: lowercase host, Value: HostInfo with best target URL
        Map<String, HostInfo> hostMap = new LinkedHashMap<>();

        for (HttpRequestResponse item : items) {
            try {
                if (item == null || item.request() == null || item.request().httpService() == null) {
                    continue;
                }
                HttpService service = item.request().httpService();
                String host = service.host().toLowerCase();
                if (host.isEmpty()) continue;

                boolean isSecure = service.secure();
                int port = service.port();

                // Build target URL: prefer HTTPS if seen in any request
                HostInfo existing = hostMap.get(host);
                if (existing == null || isSecure) {
                    String scheme = isSecure ? "https" : "http";
                    boolean nonStandardPort = (isSecure && port != 443) || (!isSecure && port != 80);
                    String targetUrl = scheme + "://" + host + (nonStandardPort ? ":" + port : "");
                    hostMap.put(host, new HostInfo(host, targetUrl));
                }
            } catch (Exception e) {
                logging.logToError("Failed to extract host from request: " + e.getMessage());
            }
        }

        if (hostMap.isEmpty()) {
            JOptionPane.showMessageDialog(mainPanel,
                "No domains found in the selected items.",
                "Send to AWS IP Rotator",
                JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        // Check if AWS manager is initialized
        if (awsManager == null) {
            JOptionPane.showMessageDialog(mainPanel,
                "AWS credentials are not configured.\n\n" +
                "Please go to the 'AWS Configuration' tab and connect to AWS first.",
                "AWS Not Connected",
                JOptionPane.ERROR_MESSAGE);
            return;
        }

        // Build set of already-configured domains (lowercase)
        Set<String> existingDomains = new LinkedHashSet<>();
        for (String domain : config.domainConfigs.keySet()) {
            existingDomains.add(domain.toLowerCase());
        }

        List<HostInfo> allHosts = new ArrayList<>(hostMap.values());

        // Show mass gateway setup dialog
        MassGatewaySetupDialog dialog = new MassGatewaySetupDialog(mainPanel, allHosts, existingDomains);
        dialog.setVisible(true);

        if (dialog.isConfirmed()) {
            List<HostInfo> selectedHosts = dialog.getSelectedHosts();
            String stageName = dialog.getStageName();
            List<String> selectedRegions = dialog.getSelectedRegions();
            executeMassGatewaySetup(selectedHosts, stageName, selectedRegions);
        }
    }

    /**
     * Add domain mappings only (no AWS interaction).
     * Extracts unique hosts from the selected items and creates empty DomainConfig entries.
     */
    private void addDomainMappingsOnly(List<HttpRequestResponse> items) {
        // Extract unique hosts (lowercase)
        Set<String> seenHosts = new LinkedHashSet<>();
        for (HttpRequestResponse item : items) {
            try {
                if (item == null || item.request() == null || item.request().httpService() == null) {
                    continue;
                }
                String host = item.request().httpService().host().toLowerCase();
                if (!host.isEmpty()) {
                    seenHosts.add(host);
                }
            } catch (Exception e) {
                logging.logToError("Failed to extract host from request: " + e.getMessage());
            }
        }

        if (seenHosts.isEmpty()) {
            JOptionPane.showMessageDialog(mainPanel,
                "No domains found in the selected items.",
                "Add Domain Mappings",
                JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        // Build set of already-configured domains (lowercase) for case-insensitive check
        Set<String> existingLower = new LinkedHashSet<>();
        for (String domain : config.domainConfigs.keySet()) {
            existingLower.add(domain.toLowerCase());
        }

        List<String> added = new ArrayList<>();
        List<String> skipped = new ArrayList<>();

        for (String host : seenHosts) {
            if (existingLower.contains(host)) {
                skipped.add(host);
            } else {
                DomainConfig dc = new DomainConfig(host);
                config.domainConfigs.put(host, dc);
                mappingsTableModel.addMapping(dc);
                existingLower.add(host);
                added.add(host);
                logging.logToOutput("Added domain mapping: " + host);
            }
        }

        if (!added.isEmpty()) {
            saveDomainMappings();
        }

        // Show summary
        StringBuilder summary = new StringBuilder();
        summary.append("Added ").append(added.size()).append(" domain(s)");
        if (!added.isEmpty()) {
            summary.append(":\n");
            for (String d : added) {
                summary.append("  + ").append(d).append("\n");
            }
        }
        if (!skipped.isEmpty()) {
            summary.append("\nSkipped ").append(skipped.size()).append(" duplicate(s)");
            summary.append(":\n");
            for (String d : skipped) {
                summary.append("  - ").append(d).append("\n");
            }
        }

        JOptionPane.showMessageDialog(mainPanel, summary.toString(),
            "Add Domain Mappings", JOptionPane.INFORMATION_MESSAGE);
    }

    /**
     * Execute mass gateway setup: create gateways for multiple hosts across multiple regions
     */
    private void executeMassGatewaySetup(List<HostInfo> selectedHosts, String stageName, List<String> selectedRegions) {
        int totalOps = selectedHosts.size() * selectedRegions.size();
        logging.logToOutput("Starting mass gateway setup: " + selectedHosts.size() + " host(s) x " +
            selectedRegions.size() + " region(s) = " + totalOps + " gateway(s)...");

        // Create progress dialog (non-modal so it doesn't block the EDT)
        JDialog progressDialog = new JDialog(SwingUtilities.getWindowAncestor(mainPanel), "Mass Gateway Setup Progress");
        progressDialog.setDefaultCloseOperation(JDialog.DO_NOTHING_ON_CLOSE);
        JPanel progressPanel = new JPanel(new BorderLayout(10, 10));
        progressPanel.setBorder(BorderFactory.createEmptyBorder(15, 15, 15, 15));

        JProgressBar progressBar = new JProgressBar(0, totalOps);
        progressBar.setStringPainted(true);
        progressBar.setString("0 / " + totalOps);
        progressPanel.add(progressBar, BorderLayout.NORTH);

        JLabel statusLabel = new JLabel("Starting...");
        statusLabel.setPreferredSize(new Dimension(450, 25));
        progressPanel.add(statusLabel, BorderLayout.CENTER);

        AtomicBoolean cancelled = new AtomicBoolean(false);
        JButton cancelButton = new JButton("Cancel");
        JPanel cancelPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        cancelPanel.add(cancelButton);
        progressPanel.add(cancelPanel, BorderLayout.SOUTH);

        progressDialog.setContentPane(progressPanel);
        progressDialog.pack();
        progressDialog.setLocationRelativeTo(mainPanel);
        progressDialog.setResizable(false);

        SwingWorker<Map<String, Object>, String> worker = new SwingWorker<>() {
            private final AtomicInteger completedOps = new AtomicInteger(0);

            @Override
            protected Map<String, Object> doInBackground() {
                Map<String, Object> result = new HashMap<>();
                Map<String, List<AwsIpRotatorManager.AwsIpRotatorGateway>> successByHost = Collections.synchronizedMap(new LinkedHashMap<>());
                Map<String, List<String>> failuresByHost = Collections.synchronizedMap(new LinkedHashMap<>());

                for (HostInfo host : selectedHosts) {
                    successByHost.put(host.domain, Collections.synchronizedList(new ArrayList<>()));
                    failuresByHost.put(host.domain, Collections.synchronizedList(new ArrayList<>()));
                }

                ExecutorService executor = Executors.newFixedThreadPool(Math.min(totalOps, 10));
                List<CompletableFuture<Void>> futures = new ArrayList<>();

                for (HostInfo host : selectedHosts) {
                    for (String region : selectedRegions) {
                        CompletableFuture<Void> future = CompletableFuture.runAsync(() -> {
                            if (cancelled.get()) {
                                failuresByHost.get(host.domain).add(region + ": Cancelled");
                                int done = completedOps.incrementAndGet();
                                publish(done + " / " + totalOps + " (cancelled)");
                                return;
                            }
                            try {
                                publish("Creating gateway " + completedOps.get() + "/" + totalOps + ": " + host.domain + " in " + region + "...");
                                logging.logToOutput("Creating gateway for " + host.domain + " in " + region + "...");
                                AwsIpRotatorManager.AwsIpRotatorGateway gateway =
                                    awsManager.createGatewayInRegion(host.targetUrl, region, stageName);

                                if (gateway != null) {
                                    successByHost.get(host.domain).add(gateway);
                                    logging.logToOutput("Created gateway for " + host.domain + " in " + region + ": " + gateway.apiId);
                                } else {
                                    failuresByHost.get(host.domain).add(region + ": " + awsManager.getLastError());
                                    logging.logToError("Failed to create gateway for " + host.domain + " in " + region);
                                }
                            } catch (Exception e) {
                                failuresByHost.get(host.domain).add(region + ": " + e.getMessage());
                                logging.logToError("Exception creating gateway for " + host.domain + " in " + region + ": " + e.getMessage());
                            }
                            int done = completedOps.incrementAndGet();
                            publish(done + " / " + totalOps);
                        }, executor);
                        futures.add(future);
                    }
                }

                try {
                    CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();
                } catch (Exception e) {
                    logging.logToError("Error during mass gateway creation: " + e.getMessage());
                } finally {
                    executor.shutdown();
                }

                result.put("successByHost", successByHost);
                result.put("failuresByHost", failuresByHost);
                return result;
            }

            @Override
            protected void process(List<String> chunks) {
                // Update progress bar and status label on the EDT
                String latest = chunks.get(chunks.size() - 1);
                int done = completedOps.get();
                progressBar.setValue(done);
                progressBar.setString(done + " / " + totalOps);
                statusLabel.setText(latest);
            }

            @Override
            @SuppressWarnings("unchecked")
            protected void done() {
                progressDialog.dispose();

                try {
                    Map<String, Object> result = get();
                    Map<String, List<AwsIpRotatorManager.AwsIpRotatorGateway>> successByHost =
                        (Map<String, List<AwsIpRotatorManager.AwsIpRotatorGateway>>) result.get("successByHost");
                    Map<String, List<String>> failuresByHost =
                        (Map<String, List<String>>) result.get("failuresByHost");

                    int totalCreated = 0;
                    int totalFailed = 0;
                    int domainsWithGateways = 0;

                    // Process results: create/update domain configs and UI tables
                    for (HostInfo host : selectedHosts) {
                        List<AwsIpRotatorManager.AwsIpRotatorGateway> gateways = successByHost.get(host.domain);
                        if (gateways == null || gateways.isEmpty()) {
                            totalFailed += failuresByHost.getOrDefault(host.domain, Collections.emptyList()).size();
                            continue;
                        }

                        domainsWithGateways++;
                        totalCreated += gateways.size();
                        totalFailed += failuresByHost.getOrDefault(host.domain, Collections.emptyList()).size();

                        // Get or create DomainConfig
                        DomainConfig dc = config.domainConfigs.get(host.domain);
                        boolean isNewDomain = (dc == null);
                        if (dc == null) {
                            dc = new DomainConfig(host.domain);
                            config.domainConfigs.put(host.domain, dc);
                        }

                        // Add each gateway to domain config
                        for (AwsIpRotatorManager.AwsIpRotatorGateway gw : gateways) {
                            String proxyUrl = gw.proxyUrl;
                            if (proxyUrl.endsWith("/")) {
                                proxyUrl = proxyUrl.substring(0, proxyUrl.length() - 1);
                            }
                            String region = extractRegionFromUrl(proxyUrl);
                            GatewayConfig gc = new GatewayConfig(proxyUrl, region);
                            dc.addGateway(gc);

                            // Add to AWS Gateways table
                            gatewaysTableModel.addRow(new Object[]{
                                gw.apiId, gw.name, gw.targetUrl, gw.proxyUrl, gw.region,
                                gw.createdDate.toString()
                            });
                        }

                        // Update or add to Domain Mappings table
                        if (isNewDomain) {
                            mappingsTableModel.addMapping(dc);
                        } else {
                            for (int i = 0; i < mappingsTableModel.getRowCount(); i++) {
                                if (host.domain.equals(mappingsTableModel.getValueAt(i, 0))) {
                                    mappingsTableModel.setValueAt(dc.getGatewayCount(), i, 1);
                                    break;
                                }
                            }
                        }
                    }

                    saveDomainMappings();

                    // Build summary
                    StringBuilder summary = new StringBuilder("Mass Setup Complete:\n\n");
                    for (HostInfo host : selectedHosts) {
                        List<AwsIpRotatorManager.AwsIpRotatorGateway> gateways = successByHost.get(host.domain);
                        List<String> failures = failuresByHost.getOrDefault(host.domain, Collections.emptyList());

                        if (gateways != null && !gateways.isEmpty()) {
                            StringBuilder regions = new StringBuilder();
                            for (int i = 0; i < gateways.size(); i++) {
                                if (i > 0) regions.append(", ");
                                regions.append(gateways.get(i).region);
                            }
                            summary.append("+ ").append(host.domain).append(": ")
                                .append(gateways.size()).append(" gateway(s) (").append(regions).append(")\n");
                        }
                        for (String failure : failures) {
                            summary.append("x ").append(host.domain).append(": Failed in ").append(failure).append("\n");
                        }
                    }

                    summary.append("\nTotal: ").append(totalCreated).append(" gateway(s) created across ")
                        .append(domainsWithGateways).append(" domain(s)");
                    if (totalFailed > 0) {
                        summary.append(", ").append(totalFailed).append(" failed");
                    }
                    if (cancelled.get()) {
                        summary.append("\n\n(Operation was cancelled)");
                    }

                    String title = (totalFailed == 0) ? "Mass Setup Complete" : "Mass Setup Complete (with errors)";
                    int messageType = (totalFailed == 0) ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE;
                    JOptionPane.showMessageDialog(mainPanel, summary.toString(), title, messageType);

                    logging.logToOutput("Mass gateway setup complete: " + totalCreated + " created, " + totalFailed + " failed");

                } catch (Exception ex) {
                    logging.logToError("Failed to process mass gateway setup results: " + ex.getMessage());
                    JOptionPane.showMessageDialog(mainPanel,
                        "Failed during mass gateway setup: " + ex.getMessage(),
                        "Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        };

        cancelButton.addActionListener(e -> {
            cancelled.set(true);
            cancelButton.setEnabled(false);
            cancelButton.setText("Cancelling...");
            statusLabel.setText("Cancelling remaining operations...");
        });

        progressDialog.setVisible(true);
        worker.execute();
    }

    /**
     * Update a gateway (non-blocking)
     */
    private void updateGateway(String apiId) {
        if (awsManager == null) {
            return;
        }

        String newTargetUrl = JOptionPane.showInputDialog(mainPanel,
            "Enter new target URL:",
            "Update Gateway",
            JOptionPane.PLAIN_MESSAGE);

        if (newTargetUrl != null && !newTargetUrl.trim().isEmpty()) {
            final String targetUrl = newTargetUrl.trim();

            try {
                new URL(targetUrl);

                logging.logToOutput("Updating gateway " + apiId + " (background operation)...");

                // Use SwingWorker to update gateway in background
                SwingWorker<Boolean, Void> worker = new SwingWorker<>() {
                    @Override
                    protected Boolean doInBackground() {
                        // This runs in background thread - won't freeze UI
                        return awsManager.updateGateway(apiId, targetUrl);
                    }

                    @Override
                    protected void done() {
                        try {
                            boolean success = get();

                            if (success) {
                                logging.logToOutput("Updated gateway " + apiId + " to point to " + targetUrl);
                                JOptionPane.showMessageDialog(mainPanel,
                                    "Gateway updated successfully!",
                                    "Success",
                                    JOptionPane.INFORMATION_MESSAGE);
                                refreshGatewayList();
                            } else {
                                JOptionPane.showMessageDialog(mainPanel,
                                    "Failed to update gateway: " + awsManager.getLastError(),
                                    "Error",
                                    JOptionPane.ERROR_MESSAGE);
                            }
                        } catch (Exception ex) {
                            logging.logToError("Failed to update gateway: " + ex.getMessage());
                            JOptionPane.showMessageDialog(mainPanel,
                                "Failed to update gateway: " + ex.getMessage(),
                                "Error",
                                JOptionPane.ERROR_MESSAGE);
                        }
                    }
                };

                worker.execute();

            } catch (MalformedURLException ex) {
                JOptionPane.showMessageDialog(mainPanel,
                    "Invalid URL format!",
                    "Error",
                    JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    /**
     * Delete a gateway
     */
    private void deleteGateway(String apiId, String name) {
        if (awsManager == null) {
            return;
        }

        int confirm = JOptionPane.showConfirmDialog(mainPanel,
            "Delete gateway " + name + " (" + apiId + ")?\n\n" +
            "This will permanently delete the API Gateway from AWS.",
            "Confirm Delete",
            JOptionPane.YES_NO_OPTION,
            JOptionPane.WARNING_MESSAGE);

        if (confirm == JOptionPane.YES_OPTION) {
            boolean success = awsManager.deleteGateway(apiId);

            if (success) {
                logging.logToOutput("Deleted gateway: " + apiId);
                JOptionPane.showMessageDialog(mainPanel,
                    "Gateway deleted successfully!",
                    "Success",
                    JOptionPane.INFORMATION_MESSAGE);
                refreshGatewayList();
            } else {
                JOptionPane.showMessageDialog(mainPanel,
                    "Failed to delete gateway: " + awsManager.getLastError(),
                    "Error",
                    JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    /**
     * Simple holder for a domain and its target URL (used by mass gateway setup)
     */
    private static class HostInfo {
        final String domain;     // e.g. "api.example.com"
        final String targetUrl;  // e.g. "https://api.example.com" or "http://api.example.com:8080"

        HostInfo(String domain, String targetUrl) {
            this.domain = domain;
            this.targetUrl = targetUrl;
        }
    }

    /**
     * Configuration storage class
     */
    private static class AwsIpRotatorConfig {
        volatile boolean enabled = false;
        final Map<String, DomainConfig> domainConfigs = new java.util.concurrent.ConcurrentHashMap<>();
        volatile boolean preserveOriginalHost = false;
    }

    /**
     * Context menu provider that adds "Send to AWS IP Rotator" to right-click menus
     */
    private class AwsIpRotatorContextMenuProvider implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> items = new ArrayList<>();

            // Collect from list views (proxy history, site map, search results, etc.)
            if (event.selectedRequestResponses() != null) {
                items.addAll(event.selectedRequestResponses());
            }

            // Collect from message editor (single item view)
            if (event.messageEditorRequestResponse().isPresent()) {
                items.add(event.messageEditorRequestResponse().get().requestResponse());
            }

            if (items.isEmpty()) {
                return Collections.emptyList();
            }

            final List<HttpRequestResponse> finalItems = items;

            JMenu submenu = new JMenu("Send to AWS IP Rotator");

            JMenuItem createGatewaysItem = new JMenuItem("Create Gateways");
            createGatewaysItem.addActionListener(e -> createGatewaysFromRequestResponses(finalItems));
            submenu.add(createGatewaysItem);

            JMenuItem addMappingsItem = new JMenuItem("Add Domain Mappings");
            addMappingsItem.addActionListener(e -> addDomainMappingsOnly(finalItems));
            submenu.add(addMappingsItem);

            return Collections.singletonList(submenu);
        }
    }

    /** The mode Burp sends a rewritten request upstream in: the client's own HTTP version (#1). */
    static HttpMode httpMode(GatewayDispatcher.Protocol protocol) {
        return protocol == GatewayDispatcher.Protocol.HTTP_2 ? HttpMode.HTTP_2 : HttpMode.HTTP_1;
    }

    /**
     * Burp's side of rotation. It hands each request to {@link GatewayDispatcher}, which rewrites it for a gateway of
     * its domain mapping; the rewritten request is sent here in the client's own HTTP version (and again through another
     * gateway when no answer comes back) and the gateway's response, or the dispatcher's 502, answers the client
     * (RequestToBeSentAction.spoof, Burp 2026.4 or later). On an older Burp it falls back
     * to handing the rewritten request back to Burp, which then picks the upstream HTTP version itself.
     */
    private class AwsIpRotatorHttpHandler implements HttpHandler {
        // A host that can never resolve (RFC 2606), so a request the rotator cannot route never reaches its target.
        private static final String NOWHERE = "aws-ip-rotator.invalid";

        private final GatewayDispatcher dispatcher = new GatewayDispatcher(new GatewayDispatcher.Settings() {
            @Override public boolean enabled() { return config.enabled; }
            @Override public Map<String, DomainConfig> mappings() { return config.domainConfigs; }
            @Override public boolean preserveOriginalHost() { return config.preserveOriginalHost; }
        }, new GatewayDispatcher.Log() {
            @Override public void output(String message) { logging.logToOutput(message); }
            @Override public void error(String message) { logging.logToError(message); }
        });
        private volatile boolean canAnswer = canAnswerRequests();

        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
            HttpService service = requestToBeSent.httpService();
            var request = new GatewayDispatcher.Request(service.secure(), service.host(), requestToBeSent.path(),
                    requestToBeSent.httpVersion());
            if (!canAnswer) return handBackToBurp(requestToBeSent, request);

            GatewayDispatcher.Result<HttpResponse> result =
                    dispatcher.dispatch(request, (outbound, timeout) -> send(requestToBeSent, outbound, timeout));
            HttpResponse response;
            if (result instanceof GatewayDispatcher.Answered<HttpResponse> answered) response = answered.response();
            else if (result instanceof GatewayDispatcher.BadGateway<HttpResponse> bad) response = HttpResponse.httpResponse(bad.response());
            else return RequestToBeSentAction.continueWith(requestToBeSent);
            try {
                return RequestToBeSentAction.spoof(response);
            } catch (LinkageError e) {
                canAnswer = false;
                logging.logToError(OLD_BURP);
                return handBackToBurp(requestToBeSent, request);
            }
        }

        // Burp's sendRequest documents no failure mode: it may throw, return no response, or return its own error page.
        // The header names let the dispatcher tell a gateway's response from Burp's page (see GatewayDispatcher.Reply).
        private GatewayDispatcher.Reply<HttpResponse> send(HttpRequest original, GatewayDispatcher.Outbound outbound,
                                                           java.time.Duration timeout) {
            HttpRequestResponse exchange = api.http().sendRequest(rewrite(original, outbound), RequestOptions.requestOptions()
                    .withHttpMode(httpMode(outbound.protocol()))
                    .withRedirectionMode(RedirectionMode.NEVER)
                    .withResponseTimeout(timeout.toMillis()));
            if (exchange == null || !exchange.hasResponse()) return null;
            HttpResponse response = exchange.response();
            return new GatewayDispatcher.Reply<>(response,
                    response.headers().stream().map(burp.api.montoya.http.message.HttpHeader::name).toList());
        }

        // Burp before 2026.4: rewrite only and let Burp send it. A request with no usable gateway goes nowhere.
        private RequestToBeSentAction handBackToBurp(HttpRequestToBeSent original, GatewayDispatcher.Request request) {
            var result = dispatcher.route(request);
            if (result instanceof GatewayDispatcher.Answered<GatewayDispatcher.Outbound> rewritten) {
                return RequestToBeSentAction.continueWith(rewrite(original, rewritten.response()));
            }
            if (result instanceof GatewayDispatcher.BadGateway) {
                return RequestToBeSentAction.continueWith(original.withService(HttpService.httpService(NOWHERE, 443, true)));
            }
            return RequestToBeSentAction.continueWith(original);
        }

        private static HttpRequest rewrite(HttpRequest original, GatewayDispatcher.Outbound outbound) {
            HttpRequest rewritten = original.withPath(outbound.path()).withUpdatedHeader("Host", outbound.hostHeader());
            if (outbound.originalHost() != null) rewritten = rewritten.withAddedHeader("X-Original-Host", outbound.originalHost());
            return rewritten.withService(HttpService.httpService(outbound.host(), outbound.port(), outbound.https()));
        }

        private boolean canAnswerRequests() {
            try {
                RequestToBeSentAction.class.getMethod("spoof", HttpResponse.class);
                return true;
            } catch (NoSuchMethodException | LinkageError e) {
                logging.logToError(OLD_BURP);
                return false;
            }
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
            return ResponseReceivedAction.continueWith(responseReceived);
        }
    }
}
