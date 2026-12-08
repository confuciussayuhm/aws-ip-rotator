package burp;

import burp.api.montoya.persistence.PersistedObject;

final class MappingPreference {
    static boolean read(PersistedObject domain) { return !Boolean.FALSE.equals(domain.getBoolean("enabled")); }

    /**
     * Sets the enabled flag on every record of the mapping's host, in whatever case each was saved: a project saved
     * by an earlier version can hold several, and the next load merges them (see MappingStore.load).
     */
    static void write(PersistedObject root, DomainConfig mapping, boolean enabled) {
        String name = MappingStore.name(mapping.getDomain());
        boolean written = false;
        for (String key : root.childObjectKeys()) {
            if (!key.startsWith("domain_")) continue;
            var domain = root.getChildObject(key);
            String host = domain.getString("domain");
            if (host != null && name.equals(MappingStore.name(host))) {
                domain.setBoolean("enabled", enabled);
                root.setChildObject(key, domain);
                written = true;
            }
        }
        if (!written) throw new IllegalStateException("No project record exists for this mapping. The change was not applied.");
    }
}
