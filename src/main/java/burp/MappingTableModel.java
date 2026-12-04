package burp;

import java.util.Map;
import java.util.function.BiConsumer;
import javax.swing.JTable;
import javax.swing.table.DefaultTableModel;

final class MappingTableModel extends DefaultTableModel {
    private static final int ENABLED = 3;
    private final Map<String, DomainConfig> domains;
    private final BiConsumer<DomainConfig, Boolean> persist;

    MappingTableModel(Map<String, DomainConfig> domains, BiConsumer<DomainConfig, Boolean> persist) {
        super(new String[]{"Domain", "Gateways", "Strategy", "Enabled"}, 0);
        this.domains = domains;
        this.persist = persist;
        domains.values().forEach(this::addMapping);
    }

    static int selectedModelRow(JTable table) {
        int view = table.getSelectedRow();
        return view < 0 ? -1 : table.convertRowIndexToModel(view);
    }

    void addMapping(DomainConfig domain) {
        addRow(new Object[]{domain.getDomain(), domain.getGatewayCount(), domain.getStrategy().toString(), null});
    }

    @Override public Class<?> getColumnClass(int column) {
        return column == ENABLED ? Boolean.class : column == 1 ? Integer.class : String.class;
    }
    @Override public boolean isCellEditable(int row, int column) { return column == ENABLED; }
    @Override public Object getValueAt(int row, int column) {
        if (column != ENABLED) return super.getValueAt(row, column);
        DomainConfig domain = domains.get(super.getValueAt(row, 0));
        return domain != null && domain.isEnabled();
    }
    @Override public void setValueAt(Object value, int row, int column) {
        if (column != ENABLED) { super.setValueAt(value, row, column); return; }
        DomainConfig domain = domains.get(super.getValueAt(row, 0));
        if (domain != null && value instanceof Boolean enabled) apply(row, domain, enabled);
    }
    void setEnabled(DomainConfig domain, boolean enabled) {
        for (int i = 0; i < getRowCount(); i++) {
            if (domain.getDomain().equals(getValueAt(i, 0)) && domains.get(domain.getDomain()) == domain) {
                apply(i, domain, enabled);
                return;
            }
        }
        throw new IllegalStateException("Domain mapping not found. Refresh the mapping list.");
    }
    private void apply(int row, DomainConfig domain, boolean enabled) {
        if (domain.isEnabled() == enabled) return;
        persist.accept(domain, enabled);
        domain.setEnabled(enabled);
        fireTableCellUpdated(row, ENABLED);
    }
}
