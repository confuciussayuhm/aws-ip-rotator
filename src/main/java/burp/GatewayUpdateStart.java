package burp;

import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * The start of Update Gateway in the AWS Gateways table, up to the update that then runs off the event thread. Update
 * Gateway works through the extension's AWS connection, and asks for the new target only once it has one. Without one,
 * as before any Test Connection to AWS or after a failed one, it shows the Not Connected warning and the output log
 * records the refusal; it asks for no target, makes no AWS client and changes no domain mapping. Use on the event
 * thread.
 */
final class GatewayUpdateStart {
    /** What Update Gateway shows and asks on screen. */
    interface Screen {
        /** Shows the Not Connected warning, which sends the user to the AWS Configuration tab. */
        void notConnected();

        /** The URL the user typed for the new target; null when they cancelled. */
        String askTarget();
    }

    /** An Update Gateway ready to run: the connection's update, and the target URL the user typed, trimmed. */
    record Ready(GatewayUpdate update, String typedTarget) {}

    private final Supplier<GatewayUpdate> currentUpdate;
    private final Screen screen;
    private final Consumer<String> log;

    /**
     * currentUpdate gives the Update Gateway of the extension's AWS connection, or null when the extension has none; log
     * writes a line to the output log.
     */
    GatewayUpdateStart(Supplier<GatewayUpdate> currentUpdate, Screen screen, Consumer<String> log) {
        this.currentUpdate = currentUpdate;
        this.screen = screen;
        this.log = log;
    }

    /**
     * Starts Update Gateway for api: the update to run, or null when it stops here, without a connection or when the
     * user cancels or types no target.
     */
    Ready start(GatewayCleanup.Resource api) {
        GatewayUpdate update = currentUpdate.get();
        if (update == null) {
            screen.notConnected();
            log.accept("Update Gateway refused for " + api.id() + " in " + api.region() + ": there is no AWS connection."
                    + " Click Test Connection to AWS in the AWS Configuration tab first.");
            return null;
        }
        String typed = screen.askTarget();
        if (typed == null || typed.trim().isEmpty()) return null;
        return new Ready(update, typed.trim());
    }
}
