package burp;

import burp.api.montoya.persistence.PersistedObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class MappingStoreTest {
    private static final String EAST = "https://abc123defg.execute-api.us-east-1.amazonaws.com/v1";
    private static final String WEST = "https://xyz789hijk.execute-api.eu-west-1.amazonaws.com/v1";
    private static final String THIRD = "https://lmn456opqr.execute-api.ap-south-1.amazonaws.com/v1";

    private final MappingStore mappings = new MappingStore();

    @Test void aGatewayAddedUnderAHostInAnotherCaseJoinsTheHostsMapping() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        mappings.addGateway("API.Example.com", new GatewayConfig(WEST, "eu-west-1"));

        assertEquals(1, mappings.all().size());
        DomainConfig mapping = mappings.find("Api.EXAMPLE.com");
        assertEquals("api.example.com", mapping.getDomain());
        assertEquals(2, mapping.getGatewayCount());
    }

    @Test void aRestApisGatewaysLeaveOnlyTheMappingsWhoseNamesAreChosenWhichComeBackInNameOrder() {
        mappings.addGateway("zulu.example", new GatewayConfig(EAST, "us-east-1"));
        mappings.addGateway("Alpha.example", new GatewayConfig(EAST, "us-east-1"));
        mappings.addGateway("alpha.example", new GatewayConfig(WEST, "eu-west-1"));
        mappings.addGateway("keep.example", new GatewayConfig(EAST, "us-east-1"));
        mappings.addGateway("other.example", new GatewayConfig(WEST, "eu-west-1"));
        List<String> changes = new ArrayList<>();
        mappings.onChange(() -> changes.add("changed"));

        var removals = mappings.removeGatewaysOf(new GatewayCleanup.Resource("us-east-1", "abc123defg"),
                name -> !name.equals("keep.example"));

        assertEquals(List.of("alpha.example 1", "zulu.example 1"),
                removals.stream().map(r -> r.mapping().getDomain() + " " + r.removed()).toList());
        assertEquals(List.of(WEST), mappings.find("alpha.example").getGateways().stream().map(GatewayConfig::getGatewayUrl).toList());
        assertEquals(1, mappings.find("keep.example").getGatewayCount());
        assertEquals(List.of("changed", "changed"), changes);
    }

    @Test void aGatewayMadeForAPathOfItsHostIsRefusedWithAMessageNamingThePath() {
        var e = assertThrows(IllegalArgumentException.class, () -> mappings.addGateway("target.example",
                new GatewayConfig(EAST, "us-east-1"), Target.parseBackend("https://target.example/base/")));

        assertEquals("abc123defg (us-east-1) was made for the path /base of https://target.example: a domain mapping "
                + "sends every path of its host through each of its gateways, so a gateway serves a whole host. Update Gateway "
                + "to https://target.example and add it again.", e.getMessage());
        assertNull(mappings.find("target.example"), "A refused gateway makes no mapping");
    }

    @Test void aRefusedGatewayLeavesTheMappingAsItWas() {
        mappings.addGateway("target.example", new GatewayConfig(WEST, "eu-west-1"));

        assertThrows(IllegalArgumentException.class, () -> mappings.addGateway("target.example",
                new GatewayConfig(EAST, "us-east-1"), Target.parse("http://target.example:8080/a/b")));

        assertEquals(List.of(WEST), mappings.find("target.example").getGateways().stream().map(GatewayConfig::getGatewayUrl).toList());
    }

    @Test void aGatewayUrlWithAnotherSchemeThanHttpOrHttpsIsRefusedWithAMessageNamingTheScheme() {
        var e = assertThrows(IllegalArgumentException.class, () -> mappings.addGateway("api.example.com",
                new GatewayConfig("ftp://gateway.example/v1", "unknown")));

        assertEquals("The gateway URL ftp://gateway.example/v1 has the scheme ftp. The rotator sends rotated requests over "
                + "http or https only, so a gateway URL must start with http:// or https://.", e.getMessage());
        assertNull(mappings.find("api.example.com"), "A refused gateway makes no mapping");
    }

    @Test void aGatewayUrlNamingNoHostIsRefused() {
        var e = assertThrows(IllegalArgumentException.class, () -> mappings.addGateway("api.example.com",
                new GatewayConfig("https:///v1", "unknown")));

        assertEquals("The gateway URL https:///v1 names no host for the rotator to send rotated requests to.", e.getMessage());
        assertNull(mappings.find("api.example.com"));
    }

    @Test void aGatewayUrlWithoutASchemeIsRefused() {
        var e = assertThrows(IllegalArgumentException.class, () -> mappings.addGateway("api.example.com",
                new GatewayConfig("abc123defg.execute-api.us-east-1.amazonaws.com/v1", "us-east-1")));

        assertEquals("The gateway URL abc123defg.execute-api.us-east-1.amazonaws.com/v1 has no scheme. The rotator sends "
                + "rotated requests over http or https only, so a gateway URL must start with http:// or https://.", e.getMessage());
    }

    @Test void aGatewayUrlThatIsNoUrlIsRefused() {
        var e = assertThrows(IllegalArgumentException.class, () -> mappings.addGateway("api.example.com",
                new GatewayConfig("https://gate way.example/v1", "unknown")));

        assertEquals("The gateway URL https://gate way.example/v1 is not a URL: Illegal character in authority at index 12.",
                e.getMessage());
        assertNull(mappings.find("api.example.com"));
    }

    @Test void httpAndHttpsGatewayUrlsWithOrWithoutAStagePathJoinTheMapping() {
        var urls = List.of(EAST, EAST + "/", "https://gateway.example", "http://gateway.example:8080/stage/v1",
                "http://10.0.0.5", "HTTPS://Gateway.Example/v1");
        for (String url : urls) assertTrue(mappings.addGateway("api.example.com", new GatewayConfig(url, "unknown")), url);

        assertEquals(urls, urls(mappings.find("api.example.com")));
        assertTrue(mappings.setWeight("api.example.com", "http://gateway.example:8080/stage/v1", 25),
                "A weight edit is never refused");
    }

    @Test void aGatewayMadeForItsHostJoinsTheMapping() {
        assertTrue(mappings.addGateway("Target.example", new GatewayConfig(EAST, "us-east-1"), Target.parse("https://target.example/")));
        assertFalse(mappings.addGateway("target.example", new GatewayConfig(EAST, "us-east-1"), Target.parse("https://target.example")));

        assertEquals(1, mappings.find("target.example").getGatewayCount());
    }

    @Test void aHostInAnotherCaseFindsAndRemovesItsMappingAndNoOther() {
        mappings.ensure("api.example.com");
        mappings.ensure("other.example");

        assertNull(mappings.find("www.example.com"));
        assertEquals("api.example.com", mappings.remove("API.EXAMPLE.COM").getDomain());
        assertNull(mappings.find("api.example.com"));
        assertEquals(List.of("other.example"), names());
    }

    @Test void aHostInAnotherScriptHasOneMappingUnderItsXnFormWhichItsRequestsFind() {
        DomainConfig mapping = mappings.ensure("bücher.example");

        assertEquals("xn--bcher-kva.example", mapping.getDomain());
        assertSame(mapping, mappings.find("xn--bcher-kva.example"), "A request carries the host in its xn-- form");
        assertSame(mapping, mappings.find("BÜCHER.example"));
        assertSame(mapping, mappings.ensure("XN--BCHER-KVA.EXAMPLE"));
        assertEquals(List.of("xn--bcher-kva.example"), names());
    }

    @Test void addDomainKeepsAHostInAnotherScriptUnderItsXnFormAndItsLogLineNamesBothForms() {
        var addition = mappings.add("bücher.example");

        assertEquals("xn--bcher-kva.example", addition.mapping().getDomain());
        assertEquals("Added domain: xn--bcher-kva.example (entered as bücher.example)", addition.message());
        assertSame(addition.mapping(), mappings.find("xn--bcher-kva.example"));
        assertTrue(addition.mapping().isEnabled());
        assertEquals(0, addition.mapping().getGatewayCount());
    }

    @Test void addDomainGivenAHostInAnotherScriptInAnotherCaseOrInItsXnFormFindsItsMappingAndMakesNoSecond() {
        DomainConfig mapping = mappings.add("bücher.example").mapping();

        assertEquals(new MappingStore.Addition(null, null), mappings.add("BÜCHER.example"));
        assertEquals(new MappingStore.Addition(null, null), mappings.add("xn--bcher-kva.example"));
        assertEquals(List.of("xn--bcher-kva.example"), names());
        assertSame(mapping, mappings.find("bücher.example"));
    }

    @Test void createGatewayForTheXnFormOfAHostAddDomainWasGivenInItsScriptAddsToThatOneMapping() {
        DomainConfig mapping = mappings.add("bücher.example").mapping();

        var result = MappingAddition.add(mappings, Target.parse("https://xn--bcher-kva.example"),
                List.of(new GatewayCreation.DeployedGateway("us-east-1", "abc123defg", EAST + "/")), true, reason -> fail(reason));

        assertEquals("xn--bcher-kva.example", result.domain());
        assertEquals(List.of("xn--bcher-kva.example"), names());
        assertEquals(List.of(EAST), urls(mapping));
    }

    @Test void addDomainRefusesAHostIdnaCannotConvertSayingWhyAndMakesNoMapping() {
        String emoji = "😀.example";

        var e = assertThrows(IllegalArgumentException.class, () -> mappings.add(emoji));

        assertEquals("The host " + emoji + " holds 😀 (U+1F600), which the extension cannot convert to the xn-- form "
                + "requests carry the host in: it converts a host by IDNA 2003, which knows only the characters of Unicode "
                + "3.2. Add the host's xn-- form instead, as Proxy history shows it.", e.getMessage());
        assertEquals(List.of(), names());
        assertNull(mappings.find(emoji), "A host with no xn-- form has no mapping to find");
    }

    @Test void addDomainRefusesAHostIdnaRefusesForAnotherReasonThanAnUnknownCharacterGivingIdnasReason() {
        String host = "b" + "ü".repeat(62) + "cher.example"; // a label whose xn-- form is longer than DNS allows

        var e = assertThrows(IllegalArgumentException.class, () -> mappings.add(host));

        assertEquals("The host " + host + " cannot be converted to its xn-- form, the form requests carry it in: "
                + "The label in the input is too long.", e.getMessage());
        assertEquals(List.of(), names());
    }

    @Test void addDomainRefusesAHostWithSharpSNamingItAndAskingForTheXnFormProxyHistoryShowsAndMakesNoMapping() {
        var e = assertThrows(IllegalArgumentException.class, () -> mappings.add("faß.de"));

        assertEquals("The host faß.de holds ß (U+00DF). Browsers keep it in the xn-- form they send the host in, but the "
                + "extension converts a host by IDNA 2003, which changes or drops it, so its mapping would not match the "
                + "host's requests. Add the host's xn-- form instead, as Proxy history shows it.", e.getMessage());
        assertEquals(List.of(), names());
        assertNull(mappings.find("fass.de"), "IDNA 2003 would have named the mapping fass.de");
        assertNull(mappings.find("faß.de"));
    }

    /**
     * The other characters browsers keep in a host's xn-- form but IDNA 2003 changes or drops, in a host IDNA 2003 would
     * convert without a word, with how the refusal names each: the Persian word nameh-i with its zero-width non-joiner,
     * and the Devanagari ksha with a zero-width joiner after its virama.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "ας.example | ς (U+03C2)",
            "نامه‌ای.example | a zero-width non-joiner (U+200C)",
            "क्‍ष.example | a zero-width joiner (U+200D)"})
    void addDomainRefusesAHostWithAnotherCharacterBrowsersKeepButIdna2003ChangesOrDropsNamingIt(String host, String named) {
        var e = assertThrows(IllegalArgumentException.class, () -> mappings.add(host));

        assertEquals("The host " + host + " holds " + named + ". Browsers keep it in the xn-- form they send the host in, "
                + "but the extension converts a host by IDNA 2003, which changes or drops it, so its mapping would not "
                + "match the host's requests. Add the host's xn-- form instead, as Proxy history shows it.", e.getMessage());
        assertEquals(List.of(), names());
    }

    @Test void addDomainRefusesAHostWithALetterNewerThanUnicode32NamingItAndAskingForTheXnFormProxyHistoryShows() {
        String host = "ൺൻ.example"; // two Malayalam chillu letters, from Unicode 5.1, which browsers convert

        var e = assertThrows(IllegalArgumentException.class, () -> mappings.add(host));

        assertEquals("The host " + host + " holds ൺ (U+0D7A), which the extension cannot convert to the xn-- form "
                + "requests carry the host in: it converts a host by IDNA 2003, which knows only the characters of Unicode "
                + "3.2. Add the host's xn-- form instead, as Proxy history shows it.", e.getMessage());
        assertEquals(List.of(), names());
    }

    @Test void addDomainRefusesAHostWithACodePointStillUnassignedGivingIdnasReasonAndNoXnFormHint() {
        String host = "͸.example"; // unassigned in every Unicode version, so browsers refuse the host too

        var e = assertThrows(IllegalArgumentException.class, () -> mappings.add(host));

        assertEquals("The host ͸.example cannot be converted to its xn-- form, the form requests carry it in: "
                + "An unassigned code point was found in the input ͸.", e.getMessage());
        assertEquals(List.of(), names());
    }

    @Test void addDomainGivenTheXnFormBrowsersSendForAHostWithSharpSMakesThatMappingWhichItsRequestsFind() {
        var addition = mappings.add("XN--FA-HIA.de");

        assertEquals("xn--fa-hia.de", addition.mapping().getDomain());
        assertEquals("Added domain: xn--fa-hia.de", addition.message());
        assertSame(addition.mapping(), mappings.find("xn--fa-hia.de"), "A browser sends faß.de as xn--fa-hia.de");
        assertNull(mappings.find("fass.de"));
    }

    @Test void addDomainKeepsAnAsciiHostInLowerCaseAndLogsItAsBefore() {
        var addition = mappings.add("API.Example.com");

        assertEquals("api.example.com", addition.mapping().getDomain());
        assertEquals("Added domain: api.example.com", addition.message());
        assertEquals(new MappingStore.Addition(null, null), mappings.add("api.example.COM"));
        assertEquals(List.of("api.example.com"), names());
    }

    @Test void aWeightEditChangesOnlyThatGatewaysWeightAndKeepsItWhereItIs() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        mappings.addGateway("api.example.com", new GatewayConfig(WEST, "eu-west-1", 30));
        mappings.addGateway("api.example.com", new GatewayConfig(THIRD, "ap-south-1"));

        assertTrue(mappings.setWeight("API.example.com", EAST, 40));

        var gateways = mappings.find("api.example.com").getGateways();
        assertEquals(List.of(EAST, WEST, THIRD), gateways.stream().map(GatewayConfig::getGatewayUrl).toList());
        assertEquals(List.of(40, 30, 100), gateways.stream().map(GatewayConfig::getWeight).toList());
        assertEquals(List.of("us-east-1", "eu-west-1", "ap-south-1"), gateways.stream().map(GatewayConfig::getRegion).toList());
    }

    @Test void aWeightEditForAGatewayNoMappingHoldsChangesNothing() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));

        assertFalse(mappings.setWeight("api.example.com", WEST, 40));
        assertFalse(mappings.setWeight("other.example.com", EAST, 40));

        assertNull(mappings.find("other.example.com"));
        assertEquals(100, mappings.find("api.example.com").getGateways().get(0).getWeight());
    }

    @Test void aProjectHoldingAHostInSeveralCasesLoadsOneMappingUnderTheLowercaseHost() {
        var project = ProjectData.object();
        project.setChildObject("domain_0", saved("API.example.com", false, EAST));
        project.setChildObject("domain_1", saved("Api.Example.com", true, EAST, WEST));
        project.setChildObject("domain_2", saved("api.example.com", false, WEST, THIRD));
        project.setChildObject("domain_3", saved("Paused.example", false, EAST));
        project.setChildObject("domain_4", saved("paused.example", false, WEST));
        project.setChildObject("domain_5", saved("other.example", true, EAST));
        var log = new ArrayList<String>();

        mappings.load(project, log::add);

        assertEquals(List.of("api.example.com", "other.example", "paused.example"), names());
        DomainConfig merged = mappings.find("api.example.com");
        assertEquals(List.of(EAST, WEST, THIRD), urls(merged));
        assertTrue(merged.isEnabled());
        assertFalse(mappings.find("paused.example").isEnabled());
        assertEquals(List.of(
                "Merged the domain mappings API.example.com, Api.Example.com, api.example.com into api.example.com: a host has one mapping whatever its case",
                "Merged the domain mappings Paused.example, paused.example into paused.example: a host has one mapping whatever its case"), log);
    }

    @Test void aProjectHoldingAHostInItsScriptAndInItsXnFormLoadsOneMappingUnderTheXnForm() {
        var project = ProjectData.object();
        project.setChildObject("domain_0", saved("bücher.example", false, EAST));
        project.setChildObject("domain_1", saved("xn--bcher-kva.example", true, EAST, WEST));
        project.setChildObject("domain_2", saved("münchen.example", false, THIRD));
        project.setChildObject("domain_3", saved("api.example.com", true, EAST));
        var log = new ArrayList<String>();

        mappings.load(project, log::add);

        assertEquals(List.of("api.example.com", "xn--bcher-kva.example", "xn--mnchen-3ya.example"), names());
        DomainConfig merged = mappings.find("xn--bcher-kva.example");
        assertEquals(List.of(EAST, WEST), urls(merged));
        assertTrue(merged.isEnabled());
        assertEquals(List.of(THIRD), urls(mappings.find("xn--mnchen-3ya.example")));
        assertFalse(mappings.find("xn--mnchen-3ya.example").isEnabled());
        assertEquals(List.of(
                "Merged the domain mappings bücher.example, xn--bcher-kva.example into xn--bcher-kva.example: a host has one "
                        + "mapping, under the xn-- form requests carry it in",
                "Converted the domain mapping münchen.example to xn--mnchen-3ya.example, the form requests carry it in"), log);
    }

    @Test void aProjectMappingWhoseHostIdnaCannotConvertIsKeptUnderItsLowerCaseNameWithAWarningAndSavedBack() {
        var project = ProjectData.object();
        project.setChildObject("domain_0", saved("😀.Example", false, EAST, WEST));
        project.setChildObject("domain_1", saved("api.example.com", true, EAST));
        var log = new ArrayList<String>();

        mappings.load(project, log::add);

        assertEquals(List.of("api.example.com", "😀.example"), names());
        DomainConfig kept = mappings.find("😀.example");
        assertEquals(List.of(EAST, WEST), urls(kept));
        assertFalse(kept.isEnabled());
        assertEquals(List.of("Kept the domain mapping 😀.example, but no request can match it: The host 😀.Example holds 😀 "
                + "(U+1F600), which the extension cannot convert to the xn-- form requests carry the host in: it converts a "
                + "host by IDNA 2003, which knows only the characters of Unicode 3.2. Add the host's xn-- form instead, as "
                + "Proxy history shows it. Remove Domain in Domain Mappings removes it."), log);

        mappings.save(project, ProjectData::object);
        var reloaded = new MappingStore();
        reloaded.load(project, message -> {});
        assertEquals(List.of("api.example.com", "😀.example"), reloaded.all().stream().map(DomainConfig::getDomain).toList());
        assertEquals(List.of(EAST, WEST), urls(reloaded.find("😀.example")));
    }

    @Test void aKeptMappingWhoseHostIdnaCannotConvertCanBePausedAndRemovedAndOtherHostsStillFindTheirs() {
        var project = ProjectData.object();
        project.setChildObject("domain_0", saved("😀.example", true, EAST));
        project.setChildObject("domain_1", saved("api.example.com", true, WEST));
        mappings.load(project, message -> {});
        DomainConfig kept = mappings.find("😀.example");

        MappingStore.saveEnabled(project, kept, false);
        var reloaded = new MappingStore();
        reloaded.load(project, message -> {});
        assertFalse(reloaded.find("😀.example").isEnabled());

        assertSame(kept, mappings.remove("😀.example"));
        assertEquals(List.of("api.example.com"), names());
        assertEquals(List.of(WEST), urls(mappings.find("API.example.com")));
        assertNull(mappings.find("bücher.example"));
    }

    @Test void aProjectMappingSavedUnderAHostWithSharpSIsKeptUnderItsLowerCaseNameWithAWarningSavedBackAndRemovable() {
        var project = ProjectData.object();
        project.setChildObject("domain_0", saved("Faß.DE", true, EAST, WEST));
        project.setChildObject("domain_1", saved("api.example.com", true, THIRD));
        var log = new ArrayList<String>();

        mappings.load(project, log::add);

        assertEquals(List.of("api.example.com", "faß.de"), names());
        DomainConfig kept = mappings.find("faß.de");
        assertEquals(List.of(EAST, WEST), urls(kept));
        assertNull(mappings.find("fass.de"), "IDNA 2003 would have loaded it as fass.de, another host");
        assertNull(mappings.find("xn--fa-hia.de"), "Requests carry the host as xn--fa-hia.de, which is not its name");
        assertEquals(List.of("Kept the domain mapping faß.de, but no request can match it: The host Faß.DE holds ß (U+00DF). "
                + "Browsers keep it in the xn-- form they send the host in, but the extension converts a host by IDNA 2003, "
                + "which changes or drops it, so its mapping would not match the host's requests. Add the host's xn-- form "
                + "instead, as Proxy history shows it. Remove Domain in Domain Mappings removes it."), log);

        mappings.save(project, ProjectData::object);
        var reloaded = new MappingStore();
        reloaded.load(project, message -> {});
        assertEquals(List.of("api.example.com", "faß.de"), reloaded.all().stream().map(DomainConfig::getDomain).toList());
        assertEquals(List.of(EAST, WEST), urls(reloaded.find("faß.de")));

        assertSame(kept, mappings.remove("Faß.de"));
        assertEquals(List.of("api.example.com"), names());
    }

    @Test void savingRewritesTheMappingRecordsAndLeavesTheProjectsOtherRecords() {
        var project = ProjectData.object();
        var settings = ProjectData.object();
        project.setChildObject("settings", settings);
        project.setChildObject("domain_0", saved("API.example.com", false, EAST));
        project.setChildObject("domain_1", saved("api.example.com", false, WEST));
        mappings.load(project, message -> {});
        mappings.find("api.example.com").setStrategy(DomainConfig.RotationStrategy.WEIGHTED);
        mappings.addGateway("api.example.com", new GatewayConfig(THIRD, "ap-south-1", 40));

        mappings.save(project, ProjectData::object);

        assertEquals(java.util.Set.of("settings", "domain_0"), project.childObjectKeys());
        assertSame(settings, project.getChildObject("settings"));
        var reloaded = new MappingStore();
        var log = new ArrayList<String>();
        reloaded.load(project, log::add);
        assertEquals(List.of(), log);
        DomainConfig mapping = reloaded.find("api.example.com");
        assertEquals(List.of(EAST, WEST, THIRD), urls(mapping));
        assertEquals(40, mapping.getGateways().get(2).getWeight());
        assertEquals(DomainConfig.RotationStrategy.WEIGHTED, mapping.getStrategy());
        assertFalse(mapping.isEnabled());
    }

    @Test void aProjectGatewayWithAnotherSchemeIsSkippedWithOneLogLineAndTheRestOfItsMappingLoads() {
        var project = ProjectData.object();
        project.setChildObject("domain_0", saved("api.example.com", true, EAST, "file:///etc/hosts", WEST));
        project.setChildObject("domain_1", saved("other.example", false, "ftp://gateway.example/v1"));
        var log = new ArrayList<String>();

        mappings.load(project, log::add);

        assertEquals(List.of("api.example.com", "other.example"), names());
        assertEquals(List.of(EAST, WEST), urls(mappings.find("api.example.com")));
        assertTrue(mappings.find("api.example.com").isEnabled());
        assertEquals(List.of(), urls(mappings.find("other.example")));
        assertEquals(List.of(
                "Skipped a gateway of the domain mapping api.example.com: The gateway URL file:///etc/hosts has the scheme file. "
                        + "The rotator sends rotated requests over http or https only, so a gateway URL must start with http:// or https://.",
                "Skipped a gateway of the domain mapping other.example: The gateway URL ftp://gateway.example/v1 has the scheme ftp. "
                        + "The rotator sends rotated requests over http or https only, so a gateway URL must start with http:// or https://."),
                log);
    }

    @Test void pausingAMappingLoadedFromRecordsInOtherCasesKeepsItPausedOnTheNextLoad() {
        var project = ProjectData.object();
        project.setChildObject("domain_0", saved("API.example.com", true, EAST));
        project.setChildObject("domain_1", saved("Api.Example.com", true, WEST));
        mappings.load(project, message -> {});

        MappingStore.saveEnabled(project, mappings.find("api.example.com"), false);

        var reloaded = new MappingStore();
        reloaded.load(project, message -> {});
        assertFalse(reloaded.find("api.example.com").isEnabled());
    }

    @Test void pausingAMappingLoadedFromRecordsInItsScriptAndItsXnFormKeepsItPausedOnTheNextLoad() {
        var project = ProjectData.object();
        project.setChildObject("domain_0", saved("😀.example", true, THIRD));
        project.setChildObject("domain_1", saved("bücher.example", true, EAST));
        project.setChildObject("domain_2", saved("xn--bcher-kva.example", true, WEST));
        mappings.load(project, message -> {});

        MappingStore.saveEnabled(project, mappings.find("xn--bcher-kva.example"), false);

        var reloaded = new MappingStore();
        reloaded.load(project, message -> {});
        assertFalse(reloaded.find("xn--bcher-kva.example").isEnabled());
        assertEquals(List.of(EAST, WEST), urls(reloaded.find("xn--bcher-kva.example")));
    }

    private List<String> names() { return mappings.all().stream().map(DomainConfig::getDomain).toList(); }
    private static List<String> urls(DomainConfig mapping) { return mapping.getGateways().stream().map(GatewayConfig::getGatewayUrl).toList(); }

    /** A mapping as a project saved it, its gateways all in us-east-1 with the default weight. */
    private static PersistedObject saved(String host, boolean enabled, String... gatewayUrls) {
        var mapping = ProjectData.object();
        mapping.setString("domain", host);
        mapping.setString("strategy", DomainConfig.RotationStrategy.ROUND_ROBIN.name());
        mapping.setBoolean("enabled", enabled);
        for (int i = 0; i < gatewayUrls.length; i++) {
            var gateway = ProjectData.object();
            gateway.setString("url", gatewayUrls[i]);
            gateway.setString("region", "us-east-1");
            gateway.setInteger("weight", 100);
            mapping.setChildObject("gateway_" + i, gateway);
        }
        return mapping;
    }
}
