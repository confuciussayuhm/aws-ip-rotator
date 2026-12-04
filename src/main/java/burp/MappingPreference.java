package burp;

import burp.api.montoya.persistence.PersistedObject;

final class MappingPreference {
    static boolean read(PersistedObject domain) { return !Boolean.FALSE.equals(domain.getBoolean("enabled")); }

    static void write(PersistedObject root, DomainConfig mapping, boolean enabled) {
        for (String key : root.childObjectKeys()) {
            if (!key.startsWith("domain_")) continue;
            var domain = root.getChildObject(key);
            if (mapping.getDomain().equals(domain.getString("domain"))) {
                domain.setBoolean("enabled", enabled);
                root.setChildObject(key, domain);
                return;
            }
        }
        throw new IllegalStateException("No project record exists for this mapping. The change was not applied.");
    }
}
