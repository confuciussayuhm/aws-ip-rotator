package burp;

import burp.api.montoya.persistence.PersistedObject;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import javax.management.MBeanServerFactory;
import javax.management.ObjectName;
import javax.swing.JCheckBox;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class MappingControlTest {
    private final DomainConfig a = new DomainConfig("alpha.example"), z = new DomainConfig("zulu.example");
    private final Map<String, DomainConfig> domains = new LinkedHashMap<>();
    private final PersistedObject store = store(), alpha = store(), zulu = store();
    private final GatewayAdministration bridge = new GatewayAdministration();
    private boolean master = true;
    private MappingTableModel table;

    @BeforeEach void setup() {
        for (var d : new DomainConfig[]{z, a}) {
            domains.put(d.getDomain(), d);
            d.addGateway(new GatewayConfig("https://example.invalid/" + d.getDomain(), "test-region"));
        }
        alpha.setString("domain", a.getDomain()); zulu.setString("domain", z.getDomain());
        store.setChildObject("domain_1", alpha); store.setChildObject("domain_0", zulu);
        table = new MappingTableModel(domains, (d, enabled) -> MappingPreference.write(store, d, enabled));
    }

    private static PersistedObject store() {
        Map<String, Object> values = new HashMap<>();
        return (PersistedObject) Proxy.newProxyInstance(PersistedObject.class.getClassLoader(), new Class[]{PersistedObject.class}, (proxy, method, args) -> switch (method.getName()) {
            case "childObjectKeys" -> values.keySet();
            case "getString", "getBoolean", "getChildObject" -> values.get((String) args[0]);
            case "setString", "setBoolean", "setChildObject" -> { values.put((String) args[0], args[1]); yield null; }
            default -> throw new AssertionError(method);
        });
    }

    private void permit() {
        bridge.setMappingAccess(new MappingAccess(domains, () -> master, table));
    }
    private JsonObject read(String json) { return JsonParser.parseString(json).getAsJsonObject(); }
    private JsonObject first() { return read(bridge.mappingStates()).getAsJsonArray("mappings").get(0).getAsJsonObject(); }
    private String change(boolean enabled) { return read(bridge.setMappingState(a.getDomain(), enabled)).get("status").getAsString(); }

    @Test void sortedCheckboxEditsOnlyTheDisplayedDomainAndPersists() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var view = new JTable(table); view.setAutoCreateRowSorter(true); view.getRowSorter().toggleSortOrder(0);
            assertEquals(2, view.getRowCount()); assertEquals(a.getDomain(), view.getValueAt(0, 0));
            view.setRowSelectionInterval(0, 0);
            assertEquals(1, MappingTableModel.selectedModelRow(view));
            assertTrue(view.editCellAt(0, 3));
            ((JCheckBox)view.getEditorComponent()).doClick();
            assertFalse(a.isEnabled()); assertTrue(z.isEnabled());
            assertEquals(false, view.getValueAt(0, 3)); assertEquals(true, view.getValueAt(1, 3));
        });
        assertFalse(MappingPreference.read(store.getChildObject("domain_1")));
        assertTrue(MappingPreference.read(store.getChildObject("domain_0")));
        assertNull(a.getNextGatewayUrl()); assertNotNull(z.getNextGatewayUrl());
        assertEquals(1, a.getGatewayCount());
        permit();
        assertFalse(first().get("enabled").getAsBoolean());
        assertEquals("APPLIED", change(true));
        assertTrue(MappingPreference.read(alpha)); assertEquals(true, table.getValueAt(1, 3));
        assertNotNull(a.getNextGatewayUrl());
    }

    @Test void inventorySeparatesMasterPreferenceAndMissingGateways() {
        permit();
        master = false;
        assertFalse(read(bridge.mappingStates()).get("masterEnabled").getAsBoolean());
        assertTrue(first().get("enabled").getAsBoolean()); assertFalse(first().get("effective").getAsBoolean());
        master = true; assertTrue(first().get("effective").getAsBoolean());
        a.clearGateways(); assertFalse(first().get("effective").getAsBoolean());
    }
    @Test void changingPreferenceCannotEnableMasterOrLoseAssignedGateways() {
        master = false; permit();
        assertEquals("APPLIED", change(false)); assertEquals("APPLIED", change(true));
        assertFalse(first().get("effective").getAsBoolean()); assertEquals(1, a.getGatewayCount());
        assertFalse(master); assertTrue(z.isEnabled());
    }
    @Test void mcpChangesApplyDirectlyButNeedOptInAndAnExactDomain() {
        assertThrows(IllegalStateException.class, bridge::mappingStates);
        assertThrows(IllegalStateException.class, () -> change(false));
        permit();
        var paused = read(bridge.setMappingState(a.getDomain(), false));
        assertEquals("APPLIED", paused.get("status").getAsString());
        assertFalse(paused.get("enabled").getAsBoolean()); assertFalse(paused.get("effective").getAsBoolean());
        assertFalse(a.isEnabled()); assertFalse(MappingPreference.read(alpha)); assertTrue(z.isEnabled());
        assertEquals("UNCHANGED", change(false));
        var resumed = read(bridge.setMappingState(a.getDomain(), true));
        assertTrue(resumed.get("enabled").getAsBoolean()); assertTrue(resumed.get("effective").getAsBoolean());
        assertThrows(IllegalStateException.class, () -> bridge.setMappingState("*", false));
        assertThrows(IllegalStateException.class, () -> bridge.setMappingState("ALPHA.example", false));
        assertTrue(a.isEnabled()); assertTrue(z.isEnabled());
    }
    @Test void revokedAccessCannotChangeMappings() {
        permit();
        bridge.setMappingAccess(null);
        assertThrows(IllegalStateException.class, () -> change(false));
        assertTrue(a.isEnabled()); assertTrue(MappingPreference.read(alpha));
    }
    @Test void missingProjectRecordDoesNotClaimSuccess() {
        alpha.setString("domain", "other.example"); permit();
        assertThrows(IllegalStateException.class, () -> change(false)); assertTrue(a.isEnabled());
        assertEquals(true, table.getValueAt(1, 3));
    }
    @Test void operationsWorkOnStandardJmxTypesWithoutAnAwsSession() throws Exception {
        var server = MBeanServerFactory.newMBeanServer();
        var name = new ObjectName(GatewayAdministration.OBJECT_NAME);
        server.registerMBean(bridge, name); permit();
        var json = (String) server.invoke(name, "setMappingState", new Object[]{a.getDomain(), false}, new String[]{"java.lang.String", "boolean"});
        assertEquals("APPLIED", read(json).get("status").getAsString());
        assertFalse(first().get("enabled").getAsBoolean());
        assertThrows(IllegalStateException.class, bridge::regions);
    }
}
