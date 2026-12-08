package burp;

import java.util.function.BiConsumer;
import javax.swing.JTable;
import javax.swing.table.DefaultTableModel;

final class MappingTableModel extends DefaultTableModel {
    private static final int ENABLED = 3;
    private final MappingStore mappings;
    private final BiConsumer<DomainConfig, Boolean> persist;

    MappingTableModel(MappingStore mappings, BiConsumer<DomainConfig, Boolean> persist) {
        super(new String[]{"Domain", "Gateways", "Strategy", "Enabled"}, 0);
        this.mappings = mappings;
        this.persist = persist;
        mappings.all().forEach(this::addMapping);
    }

    static int selectedModelRow(JTable table) {
        int view = table.getSelectedRow();
        return view < 0 ? -1 : table.convertRowIndexToModel(view);
    }

    void addMapping(DomainConfig domain) {
        addRow(new Object[]{domain.getDomain(), domain.getGatewayCount(), domain.getStrategy().toString(), null});
    }

    /** Shows the mapping's gateway count on its row, or adds a row for it when it has none. */
    void show(DomainConfig domain) {
        int row = rowOf(domain);
        if (row < 0) addMapping(domain);
        else setValueAt(domain.getGatewayCount(), row, 1);
    }

    @Override public Class<?> getColumnClass(int column) {
        return column == ENABLED ? Boolean.class : column == 1 ? Integer.class : String.class;
    }
    @Override public boolean isCellEditable(int row, int column) { return column == ENABLED; }
    @Override public Object getValueAt(int row, int column) {
        if (column != ENABLED) return super.getValueAt(row, column);
        DomainConfig domain = mappingAt(row);
        return domain != null && domain.isEnabled();
    }
    @Override public void setValueAt(Object value, int row, int column) {
        if (column != ENABLED) { super.setValueAt(value, row, column); return; }
        DomainConfig domain = mappingAt(row);
        if (domain != null && value instanceof Boolean enabled) apply(row, domain, enabled);
    }
    void setEnabled(DomainConfig domain, boolean enabled) {
        int row = rowOf(domain);
        if (row < 0) throw new IllegalStateException("Domain mapping not found. Refresh the mapping list.");
        apply(row, domain, enabled);
    }

    /** The mapping a row shows, or null when the row's host has no mapping any more. */
    DomainConfig mappingAt(int row) {
        return mappings.find((String) super.getValueAt(row, 0));
    }

    private int rowOf(DomainConfig domain) {
        for (int i = 0; i < getRowCount(); i++) {
            if (mappingAt(i) == domain) return i;
        }
        return -1;
    }
    private void apply(int row, DomainConfig domain, boolean enabled) {
        if (domain.isEnabled() == enabled) return;
        persist.accept(domain, enabled);
        domain.setEnabled(enabled);
        fireTableCellUpdated(row, ENABLED);
    }
}
