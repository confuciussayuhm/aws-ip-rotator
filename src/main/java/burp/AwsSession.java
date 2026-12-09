package burp;

import java.util.concurrent.Executor;
import java.util.function.Consumer;

/**
 * The extension's connection to AWS: the one a project makes when it opens, from the login it saved, and the one Test
 * Connection makes. It owns them: one the extension stops using, replaced by a test or in use as the extension unloads,
 * is closed.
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

    /** What Test Connection to AWS shows when its test ends, on the UI thread. The output or error log has a line by then. */
    interface Tested {
        /** It connected: manager is the extension's connection now, and the project saved the login. */
        void connected(AwsIpRotatorManager manager);

        /** It could not connect, for reason; the project kept the login it saved. */
        void failed(String reason);
    }

    private final ProjectSettings settings;
    private final Connector aws;
    private final Executor background;
    private final Executor ui;
    private final Consumer<String> output;
    private final Consumer<String> errors;
    private volatile boolean closed;
    private volatile boolean tested;
    private AwsIpRotatorManager inUse; // guarded by this; the connection the extension uses, until it is closed
    private boolean testing; // guarded by this; from the start of Test Connection until its result reaches the tab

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
                synchronized (this) {
                    if (overtaken()) {
                        manager.close();
                        return;
                    }
                    inUse = manager;
                }
                output.accept("Connected to AWS" + saved);
                connected.use(manager, settings.gatewayAdministration());
            });
        });
        return login;
    }

    /**
     * Test Connection to AWS: connects with login on the caller's thread, which {@link #startTest} keeps off the UI
     * thread. The "Allow MCP gateway inventory, creation and cleanup" box the project saved is cleared first, whether or
     * not it connects, as the tab clears that box. The connection in use is closed first too, as the tab stops using it
     * before it tests. When it connects, the project saves login in place of the one it held; when it fails, the saved
     * login stays.
     *
     * @throws Exception saying why it could not connect, or that the extension unloaded while it connected
     */
    AwsIpRotatorManager test(AwsLogin login) throws Exception {
        tested = true;
        settings.saveGatewayAdministration(false);
        closeInUse();
        AwsIpRotatorManager manager = aws.connect(login);
        synchronized (this) {
            if (closed) {
                manager.close();
                throw new IllegalStateException("The extension unloaded while it connected to AWS.");
            }
            inUse = manager;
        }
        settings.saveLogin(login);
        return manager;
    }

    /**
     * Test Connection to AWS, off the caller's thread: runs {@link #test} in the background, so Burp's window keeps
     * responding while AWS answers, then logs the result and hands it to tab on the UI thread. From here on, the
     * connection the project's saved login is still making is closed when it arrives, not used. If the extension
     * unloads first, the connection the test makes is closed and tab is told nothing.
     *
     * @return false, starting nothing, while an earlier test's result has not reached its tab yet
     */
    boolean startTest(AwsLogin login, Tested tab) {
        synchronized (this) {
            if (testing) return false;
            testing = true;
        }
        // test sets this too, but on its own thread: the saved login's connection may reach the UI thread first.
        tested = true;
        background.execute(() -> {
            AwsIpRotatorManager manager;
            try {
                manager = test(login);
            } catch (Exception e) {
                ui.execute(() -> {
                    if (closed) return;
                    testEnded();
                    errors.accept("Failed to connect to AWS: " + e.getMessage());
                    tab.failed(e.getMessage());
                });
                return;
            }
            ui.execute(() -> {
                if (closed) return; // closing the session closed manager, the connection in use
                testEnded();
                output.accept("Successfully connected to AWS in region: " + login.region());
                tab.connected(manager);
            });
        });
        return true;
    }

    private synchronized void testEnded() {
        testing = false;
    }

    /**
     * What became of started, the connection a gateway job began with: still the extension's, replaced, or closed as
     * the extension unloaded. Test Connection to AWS replaces it as the test starts, as the tab stops using it then, and
     * a job on the connection the test makes is current only once the tab has that connection.
     */
    synchronized JobConnection check(AwsIpRotatorManager started) {
        if (closed) return JobConnection.UNLOADED;
        return started != null && started == inUse && !testing ? JobConnection.CURRENT : JobConnection.REPLACED;
    }

    /**
     * On unload: the connection in use is closed, and one the project's saved login or a test is still making is closed
     * when it arrives, not used.
     */
    synchronized void close() {
        closed = true;
        closeInUse();
    }

    private synchronized void closeInUse() {
        if (inUse != null) inUse.close();
        inUse = null;
    }

    // Once the operator tests a connection, or the extension unloads, the one the saved login makes on open is not used.
    private boolean overtaken() {
        return closed || tested;
    }
}
