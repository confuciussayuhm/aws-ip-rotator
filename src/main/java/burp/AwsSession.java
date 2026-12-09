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

    /**
     * What Test Connection to AWS shows of its test: that it started, and how it ended, on the UI thread. The output or
     * error log has a line by the end.
     */
    interface Tested {
        /**
         * The session took the test, on the clicking thread before AWS is called: the tab stops using its connection and
         * shows that a test is running until it ends. A test the session refuses is never started, so the tab is left
         * as it was.
         */
        void started();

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
    /** Whether Test Connection to AWS ever started, so the connection the saved login makes on open is not used. */
    private volatile boolean everTested;
    private AwsIpRotatorManager inUse; // guarded by this; the connection the extension uses, until it is closed
    /** Whether a test is running now: from its start until its result reaches the tab. Guarded by this. */
    private boolean testRunning;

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
     * thread. The connection in use is closed first, as the tab stops using it before it tests. When it connects, the
     * project saves login in place of the one it held; when it fails, the saved login stays.
     *
     * @throws Exception saying why it could not connect, or that the extension unloaded while it connected
     */
    AwsIpRotatorManager test(AwsLogin login) throws Exception {
        everTested = true;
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
     * Test Connection to AWS, off the caller's thread: tells tab the test {@link Tested#started started}, runs
     * {@link #test} in the background, so Burp's window keeps responding while AWS answers, then on the UI thread clears
     * the "Allow MCP gateway inventory, creation and cleanup" box the project saved, whether or not it connected, as the
     * tab cleared that box, logs the result and hands it to tab. From here on, the connection the project's saved login
     * is still making is closed when it arrives, not used. If the extension unloads first, the connection the test makes
     * is closed and tab is told nothing more.
     *
     * While an earlier test's result has not reached its tab yet, it starts nothing and tells tab nothing.
     */
    void startTest(AwsLogin login, Tested tab) {
        synchronized (this) {
            if (testRunning) return;
            testRunning = true;
        }
        // test sets this too, but on its own thread: the saved login's connection may reach the UI thread first.
        everTested = true;
        tab.started();
        background.execute(() -> {
            AwsIpRotatorManager manager;
            try {
                manager = test(login);
            } catch (Exception e) {
                ui.execute(() -> {
                    if (!testEnded()) return;
                    errors.accept("Failed to connect to AWS: " + e.getMessage());
                    tab.failed(e.getMessage());
                });
                return;
            }
            ui.execute(() -> {
                if (!testEnded()) return; // closing the session closed manager, the connection in use
                output.accept("Successfully connected to AWS in region: " + login.region());
                tab.connected(manager);
            });
        });
    }

    /**
     * On the UI thread, as a test's result arrives: false when the extension unloaded meanwhile, and nothing changes.
     * The MCP settings record holds the "Allow MCP to list and change mappings" box too, which the tab saves on this
     * thread, so the gateway box is cleared here rather than on the test's thread, where the two saves could race.
     */
    private boolean testEnded() {
        if (closed) return false;
        synchronized (this) {
            testRunning = false;
        }
        settings.saveGatewayAdministration(false);
        return true;
    }

    /**
     * What became of started, the connection a gateway job began with: still the extension's, replaced, or closed as
     * the extension unloaded. Test Connection to AWS replaces it as the test starts, as the tab stops using it then, and
     * a job on the connection the test makes is current only once the tab has that connection.
     */
    synchronized JobConnection jobConnection(AwsIpRotatorManager started) {
        if (closed) return JobConnection.UNLOADED;
        return started != null && started == inUse && !testRunning ? JobConnection.CURRENT : JobConnection.REPLACED;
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
        return closed || everTested;
    }
}
