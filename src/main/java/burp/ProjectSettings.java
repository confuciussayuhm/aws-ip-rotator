package burp;

import burp.api.montoya.persistence.PersistedObject;
import java.util.List;
import java.util.function.Supplier;

/**
 * The extension's settings a Burp project saves besides the Domain Mappings, each in its own record of the project's
 * extension data.
 */
final class ProjectSettings {
    private static final String LOGIN = "aws_login";
    private static final String MCP = "mcp";

    private final PersistedObject project;
    private final Supplier<PersistedObject> newRecord;

    /** newRecord makes an empty record (PersistedObject::persistedObject in Burp). */
    ProjectSettings(PersistedObject project, Supplier<PersistedObject> newRecord) {
        this.project = project;
        this.newRecord = newRecord;
    }

    /** The login the project saved, or null when it saved none, or one with a method this version does not know. */
    AwsLogin login() {
        PersistedObject saved = project.getChildObject(LOGIN);
        if (saved == null) return null;
        AwsLogin.Method method;
        try {
            method = AwsLogin.Method.valueOf(String.valueOf(saved.getString("method")));
        } catch (IllegalArgumentException e) {
            return null;
        }
        return new AwsLogin(method, saved.getString("profile"), saved.getString("accessKey"), saved.getString("secretKey"),
                saved.getString("region"));
    }

    void saveLogin(AwsLogin login) {
        PersistedObject saved = newRecord.get();
        saved.setString("method", login.method().name());
        setIfPresent(saved, "profile", login.profile());
        setIfPresent(saved, "accessKey", login.accessKey());
        setIfPresent(saved, "secretKey", login.secretKey());
        setIfPresent(saved, "region", login.region());
        project.setChildObject(LOGIN, saved);
    }

    /** Whether "Allow MCP gateway inventory, creation and cleanup" was left ticked. */
    boolean gatewayAdministration() {
        return mcp("gatewayAdministration");
    }

    void saveGatewayAdministration(boolean allowed) {
        saveMcp(allowed, mappingAccess());
    }

    /** Whether "Allow MCP to list and change mappings" was left ticked. */
    boolean mappingAccess() {
        return mcp("mappingAccess");
    }

    void saveMappingAccess(boolean allowed) {
        saveMcp(gatewayAdministration(), allowed);
    }

    private boolean mcp(String key) {
        PersistedObject saved = project.getChildObject(MCP);
        return saved != null && Boolean.TRUE.equals(saved.getBoolean(key));
    }

    private void saveMcp(boolean gatewayAdministration, boolean mappingAccess) {
        PersistedObject saved = newRecord.get();
        saved.setBoolean("gatewayAdministration", gatewayAdministration);
        saved.setBoolean("mappingAccess", mappingAccess);
        project.setChildObject(MCP, saved);
    }

    /** The choices last used in the dialog, or {@link GatewayChoices#UNUSED} when it was never used in the project. */
    GatewayChoices choices(GatewayChoices.Dialog dialog) {
        PersistedObject saved = project.getChildObject(dialog.record);
        if (saved == null) return GatewayChoices.UNUSED;
        String regions = saved.getString("regions");
        return new GatewayChoices(saved.getString("stage"), Boolean.TRUE.equals(saved.getBoolean("multiRegion")),
                saved.getString("region"), regions == null || regions.isEmpty() ? List.of() : List.of(regions.split(",")));
    }

    void saveChoices(GatewayChoices.Dialog dialog, GatewayChoices choices) {
        PersistedObject saved = newRecord.get();
        setIfPresent(saved, "stage", choices.stage());
        saved.setBoolean("multiRegion", choices.multiRegion());
        setIfPresent(saved, "region", choices.region());
        // A region name holds no comma.
        saved.setString("regions", String.join(",", choices.regions()));
        project.setChildObject(dialog.record, saved);
    }

    // A fresh record holds no value, so a field left out reads back as null.
    private static void setIfPresent(PersistedObject record, String key, String value) {
        if (value != null) record.setString(key, value);
    }
}
