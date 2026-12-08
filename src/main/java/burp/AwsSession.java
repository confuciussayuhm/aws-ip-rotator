package burp;

import java.util.concurrent.Executor;
import java.util.function.Consumer;

/**
 * The extension's connection to AWS: the one a project makes when it opens, from the login it saved, and the one Test
 * Connection makes.
 */
final class AwsSession {
    /** Connects to AWS with a login, or throws saying why it could not. */
    interface Connector {
        AwsIpRotatorManager connect(AwsLogin login) throws Exception;
    }

    /** Takes the connection the project's saved login made, on the UI thread. */
    interface Connected {
        void use(AwsIpRotatorManager manager, boolean gatewayAdministration);
    }

    private final ProjectSettings settings;
    private final Connector aws;
    private final Executor background;
    private final Executor ui;
    private final Consumer<String> output;
    private final Consumer<String> errors;
    private volatile boolean closed;
    private volatile boolean tested;

    AwsSession(ProjectSettings settings, Connector aws, Executor background, Executor ui, Consumer<String> output,
               Consumer<String> errors) {
        this.settings = settings;
        this.aws = aws;
        this.background = background;
        this.ui = ui;
        this.output = output;
        this.errors = errors;
    }

    /**
     * On project open: connects with the login the project saved. Returns that login, for the AWS Configuration tab to
     * show, or null when the project saved none; then AWS is not called.
     */
    AwsLogin reopen(Connected connected) {
        AwsLogin login = settings.login();
        if (login == null) return null;
        String saved = " in " + login.region() + " with the " + login.method().label + " saved in this project";
        background.execute(() -> {
            AwsIpRotatorManager manager;
            try {
                manager = aws.connect(login);
            } catch (Exception e) {
                String reason = String.valueOf(e.getMessage()).strip();
                String sentence = reason.endsWith(".") ? reason : reason + ".";
                ui.execute(() -> {
                    if (overtaken()) return;
                    errors.accept("Could not connect to AWS" + saved + ": " + sentence
                            + " The AWS Configuration tab shows the saved settings; Test Connection to AWS connects with them.");
                });
                return;
            }
            ui.execute(() -> {
                if (overtaken()) {
                    manager.close();
                    return;
                }
                output.accept("Connected to AWS" + saved);
                connected.use(manager, settings.gatewayAdministration());
            });
        });
        return login;
    }

    /**
     * Test Connection to AWS: connects with login on the caller's thread. The "Allow MCP gateway inventory, creation and
     * cleanup" box the project saved is cleared first, whether or not it connects, as the tab clears that box. When it
     * connects, the project saves login in place of the one it held; when it fails, the saved login stays.
     *
     * @throws Exception saying why it could not connect
     */
    AwsIpRotatorManager test(AwsLogin login) throws Exception {
        tested = true;
        settings.saveGatewayAdministration(false);
        AwsIpRotatorManager manager = aws.connect(login);
        settings.saveLogin(login);
        return manager;
    }

    /** On unload: a connection the project's saved login is still making is closed when it arrives, not used. */
    void close() {
        closed = true;
    }

    // Once the operator tests a connection, or the extension unloads, the one the saved login makes on open is not used.
    private boolean overtaken() {
        return closed || tested;
    }
}
