package burp;

import burp.api.montoya.persistence.PersistedObject;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class ProjectSettingsTest {
    private final PersistedObject project = ProjectData.object();

    private ProjectSettings settings() {
        return new ProjectSettings(project, ProjectData::object);
    }

    @Test void anAccessKeyLoginSavedInTheProjectComesBackWhenTheProjectIsOpenedAgain() {
        settings().saveLogin(AwsLogin.accessKey("AKIAEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-2"));

        AwsLogin reopened = settings().login();

        assertEquals(AwsLogin.Method.ACCESS_KEY, reopened.method());
        assertEquals("AKIAEXAMPLEKEY", reopened.accessKey());
        assertEquals("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", reopened.secretKey());
        assertEquals("eu-west-2", reopened.region());
    }

    @Test void aProfileLoginComesBackWithItsProfileName() {
        settings().saveLogin(AwsLogin.profile("assessment", "ap-southeast-2"));

        assertEquals(new AwsLogin(AwsLogin.Method.PROFILE, "assessment", null, null, "ap-southeast-2"), settings().login());
    }

    @Test void aDefaultCredentialsLoginSavesOnlyItsRegionAndTakesAnEarlierKeyOutOfTheProject() {
        settings().saveLogin(AwsLogin.accessKey("AKIAEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-2"));

        settings().saveLogin(AwsLogin.defaultCredentials("us-west-2"));

        assertEquals(new AwsLogin(AwsLogin.Method.DEFAULT_CREDENTIALS, null, null, null, "us-west-2"), settings().login());
    }

    @Test void aProjectThatSavedNoSettingsHasNoLoginAndBothMcpBoxesOff() {
        ProjectSettings opened = settings();

        assertNull(opened.login());
        assertFalse(opened.gatewayAdministration());
        assertFalse(opened.mappingAccess());
    }

    @Test void aLoginWithAMethodThisVersionDoesNotKnowReadsAsNoLogin() {
        PersistedObject saved = ProjectData.object();
        saved.setString("method", "SSO");
        saved.setString("region", "eu-west-2");
        project.setChildObject("aws_login", saved);

        assertNull(settings().login());
    }

    @Test void eachMcpBoxComesBackAsItWasLeft() {
        settings().saveGatewayAdministration(true);
        settings().saveMappingAccess(true);
        settings().saveGatewayAdministration(false);

        assertFalse(settings().gatewayAdministration());
        assertTrue(settings().mappingAccess());
    }

    @Test void eachGatewayDialogOpensWithTheStageAndRegionsLastUsedInIt() {
        var create = new GatewayChoices("v3", true, "eu-west-1", List.of("eu-west-1", "ap-south-1"));
        var massSetup = new GatewayChoices("release", false, "ca-central-1", List.of());
        settings().saveChoices(GatewayChoices.Dialog.CREATE_GATEWAY, create);
        settings().saveChoices(GatewayChoices.Dialog.MASS_SETUP, massSetup);

        assertEquals(create, settings().choices(GatewayChoices.Dialog.CREATE_GATEWAY));
        assertEquals(massSetup, settings().choices(GatewayChoices.Dialog.MASS_SETUP));
    }

    @Test void aGatewayDialogNeverUsedInTheProjectOpensWithStageV1InUsEast1() {
        var unused = new GatewayChoices("v1", false, "us-east-1", List.of());

        assertEquals(unused, settings().choices(GatewayChoices.Dialog.CREATE_GATEWAY));
        assertEquals(unused, settings().choices(GatewayChoices.Dialog.MASS_SETUP));
    }

    @Test void addingPausingAndRemovingDomainMappingsLeavesTheSavedSettingsIntact() {
        AwsLogin login = AwsLogin.accessKey("AKIAEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-2");
        settings().saveLogin(login);
        settings().saveGatewayAdministration(true);
        settings().saveMappingAccess(true);
        var mappings = new MappingStore();
        mappings.load(project, message -> {});

        mappings.addGateway("api.example.com", new GatewayConfig("https://abc123defg.execute-api.us-east-1.amazonaws.com/v1", "us-east-1"));
        mappings.ensure("other.example");
        mappings.save(project, ProjectData::object);
        MappingStore.saveEnabled(project, mappings.find("api.example.com"), false);
        mappings.remove("other.example");
        mappings.save(project, ProjectData::object);

        ProjectSettings reopened = settings();
        assertEquals(login, reopened.login());
        assertTrue(reopened.gatewayAdministration());
        assertTrue(reopened.mappingAccess());
    }
}
