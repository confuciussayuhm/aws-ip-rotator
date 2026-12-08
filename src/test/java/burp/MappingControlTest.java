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
import static org.junit.jupiter.api.Assertions.*;

class MappingControlTest {
    private final MappingStore domains = new MappingStore();
    private DomainConfig a, z;
    private final PersistedObject store = ProjectData.object(), alpha = ProjectData.object(), zulu = ProjectData.object();
    private final GatewayAdministration bridge = new GatewayAdministration();
    private boolean master = true;
    private MappingTableModel table;

    @BeforeEach void setup() {
        for (String host : new String[]{"zulu.example", "alpha.example"}) {
            domains.addGateway(host, new GatewayConfig("https://example.invalid/" + host, "test-region"));
        }
        a = domains.find("alpha.example"); z = domains.find("zulu.example");
        alpha.setString("domain", a.getDomain()); zulu.setString("domain", z.getDomain());
        store.setChildObject("domain_1", alpha); store.setChildObject("domain_0", zulu);
        table = new MappingTableModel(domains, (d, enabled) -> MappingStore.saveEnabled(store, d, enabled));
    }

    private void permit() {
        bridge.setMappingAccess(new MappingAccess(domains, () -> master, table));
    }
    private JsonObject read(String json) { return JsonParser.parseString(json).getAsJsonObject(); }
    private JsonObject first() { return read(bridge.mappingStates()).getAsJsonArray("mappings").get(0).getAsJsonObject(); }
    private String change(boolean enabled) { return read(bridge.setMappingState(a.getDomain(), enabled)).get("status").getAsString(); }

    @Test void sortedCheckboxEditsOnlyTheDisplayedDomainAndPersists() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var view = new JTable(table); view.setAutoCreateRowSorter(true);
            view.getRowSorter().toggleSortOrder(0); view.getRowSorter().toggleSortOrder(0);
            assertEquals(2, view.getRowCount()); assertEquals(a.getDomain(), view.getValueAt(1, 0));
            view.setRowSelectionInterval(1, 1);
            assertEquals(0, MappingTableModel.selectedModelRow(view));
            assertTrue(view.editCellAt(1, 3));
            ((JCheckBox)view.getEditorComponent()).doClick();
            assertFalse(a.isEnabled()); assertTrue(z.isEnabled());
            assertEquals(false, view.getValueAt(1, 3)); assertEquals(true, view.getValueAt(0, 3));
        });
        assertFalse(MappingStore.savedEnabled(store.getChildObject("domain_1")));
        assertTrue(MappingStore.savedEnabled(store.getChildObject("domain_0")));
        assertFalse(a.isEffective(true)); assertTrue(z.isEffective(true));
        assertEquals(1, a.getGatewayCount());
        permit();
        assertFalse(first().get("enabled").getAsBoolean());
        assertEquals("APPLIED", change(true));
        assertTrue(MappingStore.savedEnabled(alpha)); assertEquals(true, table.getValueAt(0, 3));
        assertTrue(a.isEffective(true));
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
    @Test void mcpChangesApplyDirectlyButNeedOptInAndAMappedDomainInAnyCase() {
        assertThrows(IllegalStateException.class, bridge::mappingStates);
        assertThrows(IllegalStateException.class, () -> change(false));
        permit();
        var paused = read(bridge.setMappingState(a.getDomain(), false));
        assertEquals("APPLIED", paused.get("status").getAsString());
        assertFalse(paused.get("enabled").getAsBoolean()); assertFalse(paused.get("effective").getAsBoolean());
        assertFalse(a.isEnabled()); assertFalse(MappingStore.savedEnabled(alpha)); assertTrue(z.isEnabled());
        assertEquals("UNCHANGED", change(false));
        var resumed = read(bridge.setMappingState(a.getDomain(), true));
        assertTrue(resumed.get("enabled").getAsBoolean()); assertTrue(resumed.get("effective").getAsBoolean());
        assertThrows(IllegalStateException.class, () -> bridge.setMappingState("*", false));
        assertTrue(a.isEnabled()); assertTrue(z.isEnabled());
        var otherCase = read(bridge.setMappingState("ALPHA.example", false));
        assertEquals("APPLIED", otherCase.get("status").getAsString()); assertEquals("alpha.example", otherCase.get("domain").getAsString());
        assertFalse(a.isEnabled()); assertFalse(MappingStore.savedEnabled(alpha)); assertTrue(z.isEnabled());
    }
    @Test void aGatewayAddedUnderAHostInAnotherCaseUpdatesTheRowOfItsMapping() {
        domains.addGateway("ALPHA.example", new GatewayConfig("https://example.invalid/second", "test-region"));
        table.show(domains.find("ALPHA.example"));
        assertEquals(2, table.getRowCount());
        assertEquals(2, table.getValueAt(0, 1));

        table.show(domains.ensure("Beta.example"));
        assertEquals(3, table.getRowCount());
        assertEquals("beta.example", table.getValueAt(2, 0));
    }
    @Test void revokedAccessCannotChangeMappings() {
        permit();
        bridge.setMappingAccess(null);
        assertThrows(IllegalStateException.class, () -> change(false));
        assertTrue(a.isEnabled()); assertTrue(MappingStore.savedEnabled(alpha));
    }
    @Test void missingProjectRecordDoesNotClaimSuccess() {
        alpha.setString("domain", "other.example"); permit();
        assertThrows(IllegalStateException.class, () -> change(false)); assertTrue(a.isEnabled());
        assertEquals(true, table.getValueAt(0, 3));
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
