package burp;

import java.util.List;

/**
 * The stage name and regions chosen in a dialog that creates gateways: one region, or several when multiRegion is on.
 */
record GatewayChoices(String stage, boolean multiRegion, String region, List<String> regions) {
    /** What a dialog opens with until it is first used in a project. */
    static final GatewayChoices UNUSED = new GatewayChoices("v1", false, "us-east-1", List.of());

    /** The dialogs that create gateways; each keeps its own choices. */
    enum Dialog {
        CREATE_GATEWAY("create_gateway_dialog"), MASS_SETUP("mass_setup_dialog");

        final String record;

        Dialog(String record) {
            this.record = record;
        }
    }

    GatewayChoices {
        regions = List.copyOf(regions);
    }
}
