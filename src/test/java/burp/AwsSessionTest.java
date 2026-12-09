package burp;

import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class AwsSessionTest {
    private final ProjectSettings settings = new ProjectSettings(ProjectData.object(), ProjectData::object);
    private final List<AwsLogin> awsCalls = new ArrayList<>();
    private final List<Runnable> background = new ArrayList<>();
    private final List<Runnable> ui = new ArrayList<>();
    private final List<String> output = new ArrayList<>();
    private final List<String> errors = new ArrayList<>();
    private final List<String> connected = new ArrayList<>();

    private AwsSession session(AwsSession.Connector aws) {
        return new AwsSession(settings, login -> {
            awsCalls.add(login);
            return aws.connect(login);
        }, background::add, ui::add, output::add, errors::add);
    }

    private void use(AwsIpRotatorManager manager, boolean gatewayAdministration) {
        connected.add(manager + " gatewayAdministration=" + gatewayAdministration);
    }

    /** What Test Connection to AWS was told when its test ended: the dialog it shows. */
    private final List<String> testEnded = new ArrayList<>();
    /** How often Test Connection to AWS was told a test started, which greys its button and drops its connection. */
    private int testsStarted;

    private final AwsSession.Tested tab = new AwsSession.Tested() {
        @Override public void started() {
            testsStarted++;
        }

        @Override public void connected(AwsIpRotatorManager manager) {
            testEnded.add("connected " + manager);
        }

        @Override public void failed(String reason) {
            testEnded.add("failed: " + reason);
        }
    };

    @Test void aProjectThatSavedNoLoginOpensWithoutCallingAws() {
        AwsSession session = session(login -> { throw new AssertionError("AWS called"); });

        assertNull(session.reopen(this::use));

        assertEquals(List.of(), background);
        assertEquals(List.of(), awsCalls);
        assertEquals(List.of(), connected);
    }

    @Test void aSavedLoginConnectsOffTheOpeningThreadAndHandsTheConnectionToTheUiWithTheGatewayBoxAsLeft() {
        AwsLogin login = AwsLogin.profile("assessment", "eu-west-2");
        settings.saveLogin(login);
        settings.saveGatewayAdministration(true);
        AwsIpRotatorManager manager = new AwsIpRotatorManager();
        AwsSession session = session(saved -> manager);

        assertEquals(login, session.reopen(this::use));
        assertEquals(List.of(), awsCalls, "Opening the project does not wait for AWS");

        run(background);
        assertEquals(List.of(login), awsCalls);
        assertEquals(List.of(), connected, "The connection reaches the UI on its own thread");

        run(ui);
        assertEquals(List.of(manager + " gatewayAdministration=true"), connected);
        assertEquals(List.of("Connected to AWS in eu-west-2 with the AWS Profile saved in this project"), output);
        assertEquals(List.of(), errors);
    }

    @Test void aSavedLoginThatFailsToConnectIsLoggedAndLeavesTheGatewayBoxOffAndTheSavedSettingsAsTheyWere() {
        AwsLogin login = AwsLogin.accessKey("AKIAEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-2");
        settings.saveLogin(login);
        settings.saveGatewayAdministration(true);
        AwsSession session = session(saved -> { throw new IllegalStateException("The security token included in the request is invalid."); });

        assertEquals(login, session.reopen(this::use));
        run(background);
        run(ui);

        assertEquals(List.of(), connected);
        assertEquals(List.of("Could not connect to AWS in eu-west-2 with the Access Key & Secret saved in this project: The "
                + "security token included in the request is invalid. The AWS Configuration tab shows the saved settings; "
                + "Test Connection to AWS connects with them."), errors);
        assertEquals(login, settings.login());
        assertTrue(settings.gatewayAdministration(), "The box comes back on at the next connection the project opens with");
    }

    @Test void aReasonForFailingThatEndsWithoutAFullStopGetsOneBeforeTheAdvice() {
        settings.saveLogin(AwsLogin.profile("assessment", "eu-west-2"));
        AwsSession session = session(saved -> { throw new IllegalStateException("Failed to initialize with profile: Profile file contained no credentials for profile 'assessment'"); });

        session.reopen(this::use);
        run(background);
        run(ui);

        assertEquals(List.of("Could not connect to AWS in eu-west-2 with the AWS Profile saved in this project: Failed to "
                + "initialize with profile: Profile file contained no credentials for profile 'assessment'. The AWS "
                + "Configuration tab shows the saved settings; Test Connection to AWS connects with them."), errors);
    }

    @Test void aFailedTestConnectionLeavesTheSavedLoginAsItWas() {
        AwsLogin saved = AwsLogin.accessKey("AKIAEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-2");
        settings.saveLogin(saved);
        AwsSession session = session(login -> { throw new IllegalStateException("The config profile (typo) could not be found"); });

        var e = assertThrows(IllegalStateException.class, () -> session.test(AwsLogin.profile("typo", "us-east-1")));

        assertEquals("The config profile (typo) could not be found", e.getMessage());
        assertEquals(saved, settings.login());
    }

    @Test void aFailedTestConnectionClearsTheSavedGatewayBoxAsTheTabDoesOnTheUiThreadAsItsResultArrives() {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        settings.saveGatewayAdministration(true);
        settings.saveMappingAccess(true);
        AwsSession session = session(login -> { throw new IllegalStateException("The config profile (typo) could not be found"); });

        session.startTest(AwsLogin.profile("typo", "us-east-1"), tab);
        run(background);
        assertTrue(settings.gatewayAdministration(), "The MCP record holds the mapping box too, which the tab saves on the UI thread");

        run(ui);
        assertFalse(settings.gatewayAdministration(),
                "Test Connection unticks the box whether or not it connects, so the project must not tick it again on open");
        assertTrue(settings.mappingAccess());
    }

    @Test void aSuccessfulTestConnectionSavesItsLoginAndClearsTheSavedGatewayBoxOnTheUiThreadAsItsResultArrives() {
        settings.saveLogin(AwsLogin.accessKey("AKIAEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-2"));
        settings.saveGatewayAdministration(true);
        AwsIpRotatorManager manager = new AwsIpRotatorManager();
        AwsSession session = session(login -> manager);

        session.startTest(AwsLogin.profile("assessment", "us-east-1"), tab);
        run(background);
        assertEquals(AwsLogin.profile("assessment", "us-east-1"), settings.login());
        assertTrue(settings.gatewayAdministration(), "The MCP record holds the mapping box too, which the tab saves on the UI thread");

        run(ui);
        assertFalse(settings.gatewayAdministration(), "Reconnecting clears the MCP gateway opt-in, in the project too");
    }

    @Test void aConnectionThatArrivesAfterTheExtensionUnloadsIsClosedNotUsed() {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        settings.saveGatewayAdministration(true);
        AwsIpRotatorManager manager = closeable();
        AwsSession session = session(login -> manager);

        session.reopen(this::use);
        run(background);
        session.close();
        run(ui);

        assertEquals(List.of(), connected);
        assertEquals(List.of(manager), closed);
        assertEquals(List.of(), output);
    }

    @Test void aTestConnectionMadeWhileTheSavedLoginIsStillConnectingWins() throws Exception {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        settings.saveGatewayAdministration(true);
        AwsIpRotatorManager automatic = closeable();
        AwsIpRotatorManager tested = closeable();
        AwsSession session = session(login -> login.method() == AwsLogin.Method.DEFAULT_CREDENTIALS ? automatic : tested);

        session.reopen(this::use);
        assertSame(tested, session.test(AwsLogin.profile("assessment", "us-east-1")));
        run(background);
        run(ui);

        assertEquals(List.of(), connected);
        assertEquals(List.of(automatic), closed);
        assertEquals(List.of(), output);
        assertEquals(AwsLogin.profile("assessment", "us-east-1"), settings.login());
    }

    @Test void aFailedTestConnectionMadeWhileTheSavedLoginIsStillConnectingStillWins() {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        AwsIpRotatorManager automatic = closeable();
        AwsSession session = session(login -> {
            if (login.method() == AwsLogin.Method.DEFAULT_CREDENTIALS) return automatic;
            throw new IllegalStateException("The config profile (typo) could not be found");
        });

        session.reopen(this::use);
        assertThrows(IllegalStateException.class, () -> session.test(AwsLogin.profile("typo", "us-east-1")));
        run(background);
        run(ui);

        assertEquals(List.of(), connected, "The tab shows the login just tested, so the saved one's connection is not used");
        assertEquals(List.of(automatic), closed);
    }

    @Test void aTestConnectionClosesTheConnectionTheSavedLoginMadeOnceItIsReplaced() throws Exception {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        AwsIpRotatorManager automatic = closeable();
        AwsIpRotatorManager tested = closeable();
        AwsSession session = session(login -> login.method() == AwsLogin.Method.DEFAULT_CREDENTIALS ? automatic : tested);
        session.reopen(this::use);
        run(background);
        run(ui);

        assertSame(tested, session.test(AwsLogin.profile("assessment", "us-east-1")));

        assertEquals(List.of(automatic), closed);
    }

    @Test void aFailedTestConnectionClosesTheConnectionItReplacesToo() throws Exception {
        AwsIpRotatorManager first = closeable();
        AwsSession session = session(login -> {
            if (login.method() == AwsLogin.Method.ACCESS_KEY) return first;
            throw new IllegalStateException("The config profile (typo) could not be found");
        });
        session.test(AwsLogin.accessKey("AKIAEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-2"));

        assertThrows(IllegalStateException.class, () -> session.test(AwsLogin.profile("typo", "us-east-1")));

        assertEquals(List.of(first), closed, "The tab drops the connection before it tests, so nothing uses it any more");
    }

    @Test void unloadingClosesTheConnectionATestConnectionMade() throws Exception {
        AwsIpRotatorManager tested = closeable();
        AwsSession session = session(login -> tested);
        session.test(AwsLogin.profile("assessment", "us-east-1"));

        session.close();

        assertEquals(List.of(tested), closed);
    }

    @Test void aTestConnectionThatConnectsAfterTheExtensionUnloadsIsClosedNotUsed() {
        AwsIpRotatorManager tested = closeable();
        AwsSession[] unloading = new AwsSession[1];
        AwsSession session = session(login -> {
            unloading[0].close();
            return tested;
        });
        unloading[0] = session;

        var e = assertThrows(IllegalStateException.class, () -> session.test(AwsLogin.profile("assessment", "us-east-1")));

        assertEquals("The extension unloaded while it connected to AWS.", e.getMessage());
        assertEquals(List.of(tested), closed);
    }

    @Test void unloadingClosesTheConnectionTheSavedLoginMade() {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        AwsIpRotatorManager automatic = closeable();
        AwsSession session = session(login -> automatic);
        session.reopen(this::use);
        run(background);
        run(ui);

        session.close();

        assertEquals(List.of(automatic), closed);
    }

    @Test void testConnectionConnectsOffTheClickingThreadAndTellsTheTabOnTheUiThread() {
        AwsIpRotatorManager manager = new AwsIpRotatorManager();
        AwsSession session = session(login -> manager);

        session.startTest(AwsLogin.profile("assessment", "us-east-1"), tab);
        assertEquals(1, testsStarted, "The tab is told on the clicking thread, before AWS is called");
        assertEquals(List.of(), awsCalls, "The click returns without waiting for AWS");

        run(background);
        assertEquals(List.of(AwsLogin.profile("assessment", "us-east-1")), awsCalls);
        assertEquals(List.of(), testEnded, "The result reaches the tab on its own thread");

        run(ui);
        assertEquals(List.of("connected " + manager), testEnded);
    }

    @Test void aSecondTestConnectionIsRefusedUntilTheRunningOneHasToldTheTabAndLeavesTheTabAsItWas() {
        AwsIpRotatorManager manager = new AwsIpRotatorManager();
        AwsSession session = session(login -> manager);
        session.startTest(AwsLogin.profile("assessment", "us-east-1"), tab);

        session.startTest(AwsLogin.profile("other", "eu-west-2"), tab);
        assertEquals(1, testsStarted, "A refused test does not tell the tab it started, so the tab changes nothing");
        run(background);
        session.startTest(AwsLogin.profile("other", "eu-west-2"), tab);
        assertEquals(1, testsStarted, "Its result has not reached the tab yet");
        run(ui);

        assertEquals(List.of(AwsLogin.profile("assessment", "us-east-1")), awsCalls);
        assertEquals(List.of("connected " + manager), testEnded);
        assertEquals(JobConnection.CURRENT, session.jobConnection(manager), "A refused test replaces no connection");
        session.startTest(AwsLogin.profile("other", "eu-west-2"), tab);
        assertEquals(2, testsStarted, "Once it has, the tab can test again");
    }

    @Test void aTestConnectionThatConnectsClosesTheConnectionItReplacesSavesItsLoginLogsItAndHandsTheTabItsConnection() {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        AwsIpRotatorManager automatic = closeable();
        AwsIpRotatorManager tested = closeable();
        AwsSession session = session(login -> login.method() == AwsLogin.Method.DEFAULT_CREDENTIALS ? automatic : tested);
        session.reopen(this::use);
        run(background);
        run(ui);

        session.startTest(AwsLogin.profile("assessment", "us-east-1"), tab);
        run(background);
        run(ui);

        assertEquals(List.of("connected " + tested), testEnded);
        assertEquals(List.of(automatic), closed);
        assertEquals(List.of("Connected to AWS in eu-west-2 with the Default Credentials saved in this project",
                "Successfully connected to AWS in region: us-east-1"), output);
        assertEquals(List.of(), errors);
        assertEquals(AwsLogin.profile("assessment", "us-east-1"), settings.login());
    }

    @Test void aTestConnectionThatFailsClosesTheConnectionItReplacesKeepsTheSavedLoginLogsWhyAndTellsTheTabWhy() {
        AwsLogin saved = AwsLogin.defaultCredentials("eu-west-2");
        settings.saveLogin(saved);
        AwsIpRotatorManager automatic = closeable();
        AwsSession session = session(login -> {
            if (login.method() == AwsLogin.Method.DEFAULT_CREDENTIALS) return automatic;
            throw new IllegalStateException("The config profile (typo) could not be found");
        });
        session.reopen(this::use);
        run(background);
        run(ui);

        session.startTest(AwsLogin.profile("typo", "us-east-1"), tab);
        run(background);
        run(ui);

        assertEquals(List.of("failed: The config profile (typo) could not be found"), testEnded);
        assertEquals(List.of(automatic), closed);
        assertEquals(List.of("Failed to connect to AWS: The config profile (typo) could not be found"), errors);
        assertEquals(saved, settings.login());
    }

    @Test void theSavedLoginsConnectionReachingTheUiAfterTestConnectionStartsIsClosedNotUsedEvenBeforeTheTestCallsAws() {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        settings.saveGatewayAdministration(true);
        AwsIpRotatorManager automatic = closeable();
        AwsIpRotatorManager tested = closeable();
        AwsSession session = session(login -> login.method() == AwsLogin.Method.DEFAULT_CREDENTIALS ? automatic : tested);
        session.reopen(this::use);
        run(background);

        session.startTest(AwsLogin.profile("assessment", "us-east-1"), tab);
        run(ui);

        assertEquals(List.of(), connected, "The tab shows the login being tested, so the saved one's connection is not used");
        assertEquals(List.of(automatic), closed);
        assertEquals(List.of(), output);

        run(background);
        run(ui);
        assertEquals(List.of("connected " + tested), testEnded);
    }

    @Test void aTestConnectionThatConnectsAfterTheExtensionUnloadsClosesItsConnectionAndShowsNothing() {
        AwsIpRotatorManager tested = closeable();
        AwsSession session = session(login -> tested);
        session.startTest(AwsLogin.profile("assessment", "us-east-1"), tab);

        session.close();
        run(background);
        run(ui);

        assertEquals(List.of(tested), closed);
        assertEquals(List.of(), testEnded);
        assertEquals(List.of(), output);
        assertEquals(List.of(), errors);
    }

    @Test void aTestConnectionWhoseResultIsStillOnItsWayToTheTabAsTheExtensionUnloadsClosesItsConnectionAndShowsNothing() {
        AwsIpRotatorManager tested = closeable();
        AwsSession session = session(login -> tested);
        session.startTest(AwsLogin.profile("assessment", "us-east-1"), tab);

        run(background);
        session.close();
        run(ui);

        assertEquals(List.of(tested), closed);
        assertEquals(List.of(), testEnded);
        assertEquals(List.of(), output);
        assertEquals(List.of(), errors);
    }

    @Test void aGatewayJobStartedOnTheConnectionInUseStaysCurrentUntilTestConnectionStartsAndThenIsReplaced() {
        AwsIpRotatorManager first = closeable();
        AwsIpRotatorManager second = closeable();
        AwsSession session = session(login -> login.region().equals("eu-west-2") ? first : second);
        session.startTest(AwsLogin.profile("assessment", "eu-west-2"), tab);
        run(background);
        run(ui);
        assertEquals(JobConnection.CURRENT, session.jobConnection(first));

        session.startTest(AwsLogin.profile("assessment", "us-east-1"), tab);
        assertEquals(JobConnection.REPLACED, session.jobConnection(first), "The tab stops using a connection as its test starts");
        run(background);
        assertEquals(JobConnection.REPLACED, session.jobConnection(second), "No job runs on the tested one before the tab has it");
        run(ui);

        assertEquals(JobConnection.REPLACED, session.jobConnection(first));
        assertEquals(JobConnection.CURRENT, session.jobConnection(second));
    }

    @Test void aGatewayJobsConnectionIsReplacedByATestConnectionThatFailsToo() {
        AwsIpRotatorManager first = closeable();
        AwsSession session = session(login -> {
            if (login.region().equals("eu-west-2")) return first;
            throw new IllegalStateException("The config profile (typo) could not be found");
        });
        session.startTest(AwsLogin.profile("assessment", "eu-west-2"), tab);
        run(background);
        run(ui);

        session.startTest(AwsLogin.profile("typo", "us-east-1"), tab);
        run(background);
        run(ui);

        assertEquals(JobConnection.REPLACED, session.jobConnection(first));
    }

    @Test void aGatewayJobOnTheSavedLoginsConnectionIsCurrentUntilTheExtensionUnloads() {
        settings.saveLogin(AwsLogin.defaultCredentials("eu-west-2"));
        AwsIpRotatorManager automatic = closeable();
        AwsSession session = session(login -> automatic);
        session.reopen(this::use);
        run(background);
        run(ui);
        assertEquals(JobConnection.CURRENT, session.jobConnection(automatic));

        session.close();

        assertEquals(JobConnection.UNLOADED, session.jobConnection(automatic));
    }

    private final List<AwsIpRotatorManager> closed = new ArrayList<>();

    private AwsIpRotatorManager closeable() {
        return new AwsIpRotatorManager() {
            @Override public void close() {
                closed.add(this);
            }
        };
    }

    private static void run(List<Runnable> queue) {
        while (!queue.isEmpty()) queue.remove(0).run();
    }
}
