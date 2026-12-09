# AWS IP Rotator

A Burp Suite extension that manages AWS API Gateway proxies for IP rotation. Create, configure, and delete gateways directly from Burp — no external tools or Python dependencies needed. Every request to a configured domain is automatically rewritten to route through AWS API Gateway, rotating your source IP with each request.

Inspired by [fireprox](https://github.com/ustayready/fireprox) by [@ustayready](https://github.com/ustayready).

## Features

**Gateway Management**
- Create/update/delete API Gateways directly from Burp
- Bulk multi-region creation — spin up gateways in up to 16 AWS regions with one click
- Parallel operations — all AWS calls run in background threads (6-16x faster, never freezes Burp)
- Configurable stage names with built-in security blacklist
- Mass gateway setup via context menu with progress dialog and cancel support

**IP Rotation**
- Multiple gateways per domain for maximum IP diversity
- Three rotation strategies: Round Robin, Random, and Weighted Random
- Per-domain strategy configuration with adjustable gateway weights (1-100)
- Thread-safe rotation across concurrent Burp tools

**Request Routing**
- Automatic request rewriting (host, path, SNI) for configured domains
- Multiple simultaneous target domains, each with independent routing
- Optional `X-Original-Host` header for debugging
- Master enable/disable switch for instant kill
- Each rotated request goes upstream in the client's own HTTP version (see [How rotated requests are sent](#how-rotated-requests-are-sent))

**Context Menu (right-click)**
- **Send to AWS IP Rotator > Create Gateways** — extract domains from selected requests, bulk-create gateways across regions, and auto-configure domain mappings
- **Send to AWS IP Rotator > Add Domain Mappings** — import domains without AWS credentials or gateway creation

**Persistence**
- Domain mappings, gateway assignments, rotation strategies, and enable state are saved to the Burp project file and restored on load
- The AWS Configuration settings, including the secret key in plain text, both MCP opt-ins and the last stage and region choices of the two gateway dialogs are saved too, and the project reconnects to AWS when it opens (see [What the project saves](#what-the-project-saves))
- One mapping per host, whatever case the host is written in, and a host in another script kept in the `xn--` form its requests carry (see [Configure Domain Mappings](#3-configure-domain-mappings))

## Prerequisites

1. **Java 17+**
2. **Maven** (build from source)
3. **Burp Suite** Professional or Community, **2026.4 or later** for the send, retry and 502 described in
   [How rotated requests are sent](#how-rotated-requests-are-sent). The extension is built against montoya-api 2026.7.
   It still loads on an older Burp, with less (see the end of that section).
4. **AWS IAM user** with `apigateway:*` permissions (or scoped GET/POST/PUT/DELETE/PATCH)

## Building

```bash
cd aws-ip-rotator
mvn clean package
# Output: target/aws-ip-rotator-1.0.0.jar
```

## Installation

1. In Burp Suite, go to **Extensions > Installed > Add**
2. Set type to **Java**, select `target/aws-ip-rotator-1.0.0.jar`
3. Confirm "AWS IP Rotator loaded successfully!" in the Output tab

## Usage

### 1. Configure AWS Credentials

Open the **AWS IP Rotator** tab > **AWS Configuration** sub-tab. Choose an authentication method:

| Method | Source |
|--------|--------|
| **Default Credentials** | `~/.aws/credentials`, environment variables, or EC2 instance profile |
| **AWS Profile** | Named profile from `~/.aws/credentials` |
| **Access Key & Secret** | Explicit key pair entered in the UI |

Click **Test Connection to AWS** to validate. The test runs in the background, so Burp keeps responding while AWS answers; the button stays greyed out until the result shows, and if the extension unloads first, the test's connection is closed and no result shows. When the test connects, the Burp project saves the method, profile name, access key, secret key and region; a failed test leaves the saved ones as they were.

Each test replaces the extension's connection to AWS, whether it connects or fails, and the extension closes the connection it was using; it also closes the one in use when it unloads. Work already running on the replaced connection finishes on it: a **Refresh List**, **Delete Gateway**, **Update Gateway** or **Send to AWS IP Rotator** setup carries on through the connection it started with. A **Refresh List** still running then adds no more rows to the AWS Gateways table, which follows the new connection, and the output log says it stopped; click **Refresh List** again to list what the new connection reaches. **Create Gateway** carries on too and still ends with its summary of each gateway it created and each region that failed, but it leaves those gateways out of the AWS Gateways table and the summary says how many it left out and why; **Refresh List** shows them once a connection reaches that account again. A **Send to AWS IP Rotator** setup does the same with the AWS Gateways table and its summary, but it still adds each gateway it created to its host's domain mapping, since the gateway exists in AWS and its URL works. An MCP creation or cleanup run ends early instead: whatever it had not done yet when you tested is reported as `SessionChanged`.

#### What the project saves

The Burp project file keeps, in the extension's own project data:

- the AWS Configuration settings from the last **Test Connection to AWS** that connected: authentication method, profile name, access key, **secret key** and region;
- both MCP checkboxes, **Allow MCP gateway inventory, creation and cleanup** and **Allow MCP to list and change mappings**, each as you last left it;
- the stage name and region choices last used in the **Create Gateway** dialog, and separately those last used in the mass setup dialog, saved when you click **Create** or **Setup**.

**The secret key is saved in the project file in plain text.** Anyone who has the project file has the key: sharing the project file shares your AWS credentials. For a project you will share, use **Default Credentials** or **AWS Profile**: once a test connects with either, the project no longer saves a key. Otherwise rotate the key after sharing.

When the project opens, the AWS Configuration tab shows the saved settings and the extension connects to AWS with them in the background, without holding up Burp; the output log says when it has connected. **Allow MCP to list and change mappings** is ticked again straight away if it was saved ticked. **Allow MCP gateway inventory, creation and cleanup**, if it was saved ticked, is ticked again only once that connection succeeds, so `burp-mcp-server` can use the gateway tools right after the project opens. If the connection fails, the error log says why, the fields stay filled, and the box stays off until **Test Connection to AWS** connects. A project with no saved settings, such as one from an older version, opens with empty fields and both boxes off, and makes no connection.

#### Account inventory, creation and cleanup through Burp MCP (optional)

Load the matching `burp-mcp-server` extension in the **same Burp instance**. After a successful AWS connection, select **Allow MCP gateway inventory, creation and cleanup** in AWS Configuration. MCP calls then act directly, with no prompt in Burp. **Test Connection to AWS** clears this opt-in, in the project too, whether or not it connects; the project's own connection when it opens keeps it (see [What the project saves](#what-the-project-saves)). This uses the existing Burp MCP listener and an in-process JMX bean; no second port or AWS credentials in the MCP client are needed. Keep the listener on loopback, restrict who can access it, and do not expose the JVM management server to untrusted clients. API names and IDs are account data.

1. **Inventory:** `list_aws_gateway_regions` returns the SDK-supported regions in the connected partition, by API family. For `list_aws_gateways`, request each family (`REST` or `V2`, which covers HTTP and WebSocket APIs) in each returned region and follow `nextPosition` until null. This is AWS inventory, not the local domain-mapping list. A `targetUrl` filter (REST only) matches gateways by the rotator's naming: a filtered page covers up to 500 APIs and keeps only those named `aws_ip_rotator_<host with dots as underscores>` whose backend is that URL without its path (`https://api.example.com/v2` and `https://api.example.com` find the same gateways, as gateways are made for a whole host; see step 4), so it stays fast however many other APIs the account holds. A gateway renamed, or made by another tool under another name, is not found by `targetUrl`; list without it to see every API. `ERROR` and `PARTIAL` mean coverage is incomplete; an inaccessible or disabled region is not an empty region.
2. **Rotator gateways:** `list_rotator_gateways` lists every rotator gateway in the account across the 16 regions of the Create Gateway form (or the `regions` you pass), with each one's backend `targetUrl` and `proxyUrl`. Pass `targetUrl` to check whether a gateway already exists for an endpoint. `targetUrl` matches gateways by the rotator's naming, like the check before creation: only APIs named `aws_ip_rotator_<host with dots as underscores>` are read and kept when their backend is that URL without its path, so a region full of other APIs costs one inventory read. A gateway renamed, or made by another tool under another name, is found only by listing without `targetUrl`. A rotator gateway is any REST API with the shape this extension creates (the same rule as the AWS Gateways table), whoever created it and from whichever Burp project. Only `complete: true` means every region was read in full; a `PARTIAL`, `ERROR` or `TIMEOUT` region is not an empty one. No request is sent to the backend URL.
3. **Cleanup:** `delete_aws_gateways` takes 1 to 500 `{region, apiId}` pairs, so it can delete all rotator gateways or only some, and deletes them directly. It deletes each entire REST API, **including all stages**, not just a Burp table entry. Any other kind of API is refused (`REFUSED`, `NotARotatorGateway`); one that is already gone is reported `NOT_FOUND` and its table row is cleared. If a Burp domain mapping uses a gateway, deleting it also needs **mapping access** in the Domain Mappings tab, and the gateway is removed from those mappings. AWS allows about one REST API deletion every 30 seconds per region, so regions run in parallel and a large batch takes minutes: the call returns within 25 seconds, and `get_aws_gateway_deletion_progress` follows the run to `COMPLETE`. Check for custom domains and other consumers yourself. V2 APIs are inventory-only.

4. **Create:** `create_aws_gateways` takes one `targetUrl`, `regions` (one or more distinct regions from the Create Gateway form), optional `stageName` (default `v1`) and optional `addToDomainMapping` (default `false`). In a target URL, write a host in another script in its `xn--` form, such as `https://xn--bcher-kva.example` for `bücher.example`, and a path in another script percent-encoded, such as `/%C3%BC`; a host percent-encoded or in its own script is refused. It creates the gateways directly, with no dialog. In each region it first reads the API list, 500 at a time, and inspects only the APIs named as this extension names a gateway for that host (`aws_ip_rotator_<host with dots as underscores>`), so the check stays fast however many other APIs the account holds. The name is lowercase, as hosts are case-insensitive; a gateway an older version named with the host's capitals, such as `aws_ip_rotator_Target_Example`, is still matched, here and by the `targetUrl` filters above. A gateway is made for a whole host: a `targetUrl` with a path, such as `https://api.example.com/v2`, gets gateways for `https://api.example.com`, and the check, the gateway name and the mapping use that host too. The reply's `targetUrl` stays as sent, and the reply then carries a `note` naming the path dropped and the target used (it has no `note` when `targetUrl` has no path). One whose backend is that host returns `EXISTS` with its API IDs and nothing is created; a gateway an older version made for a path of the host is not one, so a new one is created next to it; a gateway for the same URL made by another tool under another name is not detected. An incomplete read returns `UNVERIFIED` and nothing is created; otherwise it creates and returns `CREATED` with the API ID and proxy URL, or `FAILED` with the AWS error code. A `FAILED` entry with an API ID is an API whose stage did not deploy; delete it with step 3. The check is a point-in-time read, not an AWS uniqueness guarantee. New gateways appear in the AWS Gateways table. With `addToDomainMapping: true`, the target host's mapping gets one gateway in each requested region, whether the run created it or it already existed (a new mapping starts enabled). An `EXISTS` region contributes its oldest gateway that has a deployed stage (the lowest API ID among equally old ones, whatever order AWS lists them in), through that stage's URL, as a created one does; a region whose gateways have no stage is left out. A region the mapping already holds a gateway from, for example one added with **Use Selected** in the AWS Gateways table, gains nothing, whether the run created a gateway there or found one: the mapping keeps the one it holds. A mapping gateway counts for the region stored with it, or for the region its execute-api URL names when none is stored, and is not checked against AWS: `delete_aws_gateways` and **Delete Gateway** in the AWS Gateways table take a deleted gateway out of the mappings, but a deletion outside Burp leaves its URL there, still covering its region, until you remove it. Stages are read oldest gateway first, and when one cannot be read before a deployed one is found the region adds nothing rather than a younger gateway; Burp's error log names the region, API ID and cause. A gateway the run created in a region the mapping already covers still exists in AWS and in the AWS Gateways table; **Use Selected** there adds it. A gateway already in the mapping is not added again, so `mapping.added` counts only new ones and running the same call twice adds 0; `mapping.gatewayCount` is what the mapping holds. This also needs **mapping access** in the Domain Mappings tab and is refused before any AWS call without it. The master switch is never changed. Only one creation runs at a time. The call returns within 25 seconds with `state` `RUNNING` or `COMPLETE`, `completed` out of `total` regions, and each region's status (`QUEUED`, `CHECKING` or `CREATING` while it runs). Creation continues in Burp after a `RUNNING` reply; follow it with `get_aws_gateway_creation_progress` until `COMPLETE`.

5. **Test:** `test_aws_gateways` sends one `GET` (or `HEAD`) through each of 1 to 32 `gatewayUrls`, all at once, with an optional `path` appended to the stage path as real rotated traffic is, and optional `headers` (up to 20 `"Name: value"` lines, such as a cookie; only their names are echoed back). Each gateway reports `RESPONDED` (the target answered; its HTTP status, timing and the start of the body, plus `targetAwsError` when the target is itself an API Gateway that answered with an error), `AWS_ERROR` (the rotator gateway answered itself, with its error type) or `NO_RESPONSE`. It can also test every gateway of a domain mapping by `domain`, which needs **mapping access** instead. The test ignores the master switch and mapping state, changes nothing, and its requests show in Burp's Logger.

The AWS principal needs API Gateway control-plane `apigateway:GET` for connection testing and inventory (including REST resources and integrations for endpoint matching), `apigateway:POST` and `apigateway:PUT` for creation (import and deployment), `apigateway:PATCH` and `apigateway:POST` for **Update Gateway** (it changes integrations and stages and creates a deployment), and `apigateway:DELETE` for cleanup. **Update Gateway** also needs `apigateway:PUT`, to add the ANY method on `/` and its integration to a gateway made before gateways had one, and `apigateway:DELETE`, to remove that method again when a later step of the update fails. Cleanup does not need create, update, tag, or invoke permissions.

### 2. Create Gateways

**From the AWS Gateways tab:**

1. Click **Create Gateway**
2. Enter the target URL (e.g. `https://api.example.com`)
3. Set the stage name (default: `v1`) — see [Stage Name Security](#stage-name-security) below
4. Choose a single region or check **Create in multiple regions** (use **Select All Regions** for all 16)
5. Click **Create** — gateways are provisioned in parallel (~2-3s regardless of count)

In a target URL, write a host in another script in its `xn--` form, such as `https://xn--bcher-kva.example` for `bücher.example`, and a path in another script percent-encoded, such as `/%C3%BC`; a host percent-encoded or in its own script is refused. **Update Gateway** takes its target URL the same way.

The dialog opens with the stage name and regions last used in it in this project; the mass setup dialog below keeps its own.

A gateway is made for a whole host, so the path of the target URL is dropped: `https://api.example.com/v2` gets a gateway for `https://api.example.com`, and the result dialog says so. A domain mapping sends every request for its host through one of its gateways and keeps the request's own path, so a gateway made for `/v2` would send a request for `/users` to `/v2/users`, and another gateway of the same mapping would not. **Update Gateway** drops the path the same way. Mass setup takes only the host of each request.

A gateway passes every HTTP method to its target, on the root path `/` as on every path below it: its root has an ANY method, as `/{proxy+}` does. A gateway made by an earlier version of the extension answers only `GET` on `/`; a `HEAD`, `POST` or any other method for `/` gets API Gateway's own 403 `MissingAuthenticationTokenException`, which the target never sent. Paths below the root are not affected. To bring such a gateway up to date, select it in the AWS Gateways table, click **Update Gateway** and enter the target it already has: the update adds ANY on `/`, and the gateway keeps its domain mappings, since its host does not change. There is no need to delete and recreate it.

Other operations: **Refresh List** (scans all 16 regions in ~500ms), **Use Selected** (auto-adds gateway to domain mappings), **Update Gateway** (see below), **Delete Gateway** (multi-select supported; each gateway AWS deletes is also removed from every domain mapping that uses it, and the saved mappings change with it). A gateway AWS no longer has, because it was deleted in the AWS console, from another Burp or by `delete_aws_gateways` since the last refresh, is treated the same way: it leaves the table and every domain mapping, and the summary lists it as already gone rather than as a failed deletion. Any other AWS error leaves the gateway in the table and in its mappings, and the summary lists it under failed deletions.

**From the context menu (mass setup):**

1. Select requests in Proxy history, Site map, etc.
2. Right-click > **Send to AWS IP Rotator > Create Gateways**
3. Review extracted domains, choose regions and stage name
4. Click **Setup** — a progress dialog tracks each operation with a **Cancel** button

Each host becomes a target URL from the request's scheme, host and port (the port only when it is not the scheme's default), read by the same parser as the Create Gateway form, so its gateways are made and named as that form would make and name them. A host using HTTPS in any selected request gets an HTTPS target. An IPv6 address is written in brackets, as in `https://[2001:db8::1]:8443`. A host the parser refuses, such as one with a space in it or one in another script that is not in its `xn--` form, gets no gateway: it is left out of the setup dialog and named with the reason in the summary at the end.

When the setup ends, each gateway it created joins its host's domain mapping and the AWS Gateways table, and the summary lists them with each region that failed. If **Test Connection to AWS** replaced the connection while the setup ran, the gateways join only their mappings and the summary says how many were left out of the table (see [AWS Configuration](#1-configure-aws-credentials)). If the extension unloads while the setup runs, the setup changes no mapping, adds no row and shows no summary.

### 3. Configure Domain Mappings

In the **Domain Mappings** tab:

1. **Add Domain** — enter the target domain (e.g. `api.example.com`). Enter a host in another script as you write it, such as `bücher.example`, or in its `xn--` form: either way the mapping is kept under the `xn--` form, `xn--bcher-kva.example`, which is the form browsers send the host in, and the table and the extension output log show it. A host with `ß`, `ς`, a zero-width joiner or non-joiner, or a character newer than Unicode 3.2 must be entered in its `xn--` form (see below)
2. In the right panel, **Add Gateway** — paste or enter the gateway URL; region and weight are auto-detected
3. Repeat to add gateways from additional regions
4. Choose a **Rotation Strategy** (Round Robin / Random / Weighted Random)
5. Check **Enable IP Rotation** (master switch) to activate routing

The gateway list in the right panel shows the selected mapping's gateways in the order the mapping holds them, which is the order Round Robin visits them, so **Remove Gateway** and **Edit Weight** act on the gateway you selected. The list follows every change to that mapping as it happens, whatever made it: the buttons beside it, **Use Selected** in the AWS Gateways tab, **Create Gateways**, MCP gateway creation, or a gateway deletion that takes a gateway out of its mappings. You do not need to select the mapping again to see the change. **Edit Weight** changes the weight in place: the gateway keeps its place in the mapping and in the list, and stays selected. **Add Gateway** with a URL the mapping already holds adds nothing and tells you the mapping already holds it; **Use Selected** lists such a gateway under *Not added*.

A gateway URL must be an `http` or `https` URL with a host, with or without a stage path; the rotator can send rotated requests to no other. **Add Gateway** refuses any other URL, such as `ftp://` or `file://`, with a message naming its scheme, and nothing is added. Gateways from **Use Selected**, **Create Gateways** and MCP gateway creation pass the same check: one it refuses is left out of the mapping and named in the result dialog or the extension error log. A project saved with such a gateway loads without it, the rest of its mapping intact; the extension output log names the gateway and its scheme, and the next save of the mappings drops it from the project.

A mapping takes no gateway made for a path of its host, such as one an older version made for `https://api.example.com/v2`: **Use Selected** and MCP gateway creation refuse it with a message naming its path. **Add Gateway** refuses it too while Burp is connected to AWS and the URL is an execute-api stage URL (`https://<api-id>.execute-api.<region>.amazonaws.com/<stage>`): it reads that gateway's target from AWS before adding it. Not connected, or with any other URL, Add Gateway cannot know the target and adds the gateway unchecked. A project saved with one in a mapping still loads it, since the project does not save a gateway's target. Such a gateway leaves its mappings the first time the rotator reads its target from AWS: a **Refresh List** in the AWS Gateways tab, `list_rotator_gateways`, `list_aws_gateways` with a `targetUrl`, or the check before MCP gateway creation. It is taken out of every mapping, the mappings are saved, and the extension output log names the gateway and its path. To use such a gateway again, select it, click **Update Gateway**, enter the bare host (`https://api.example.com`), then **Use Selected**.

**Update Gateway** points the selected gateway at a new target, in the region its row lists, whatever region AWS Configuration names. It repoints the gateway's root and `/{proxy+}` integrations, then deploys every stage of the gateway, so its stage URLs serve the new target for the root path and every path below it; the dialog names the stages it deployed. A gateway whose root has no ANY method, made before gateways had one, gets one first, pointed at the new target, so every method on `/` reaches it; the dialog and the extension output log say when it was added. If a step fails, the error dialog names it, and the update puts back what it had changed: each stage serves its previous deployment again, an ANY method it added on `/` is removed, and the table keeps listing the target the stages serve. If putting back fails too, the dialog says which step failed and asks you to run Update Gateway again. A gateway pointed at another host leaves every domain mapping for a host other than the new target's, since it would send that host's requests to the new host; the dialog and the extension output log name each mapping it left, and the saved mappings change with it. **Use Selected** adds it to the new host's mapping. A gateway kept on its host, such as one moved from `https://api.example.com/v2` to `https://api.example.com`, stays in its mappings.

A host has one mapping whatever case it is written in. Hosts are matched without regard to case, so `API.Example.com` and `api.example.com` name the same mapping, which is listed under the lowercase host. Adding a domain, adding a gateway (from this tab, **Use Selected** in the AWS Gateways tab, **Create Gateways**, or MCP gateway creation), pausing, removing, and routing requests all find that one mapping.

A host in another script has one mapping too, kept under its `xn--` form: browsers and other clients send such a host in that form, so its requests find the mapping. **Add Domain** takes the host in its own script and converts it with IDNA (as Java's `java.net.IDN` does), so `bücher.example` and `BÜCHER.example` both give the mapping `xn--bcher-kva.example`, and the extension output log names both forms: `Added domain: xn--bcher-kva.example (entered as bücher.example)`. A gateway for `https://xn--bcher-kva.example` from **Create Gateway**, mass setup or MCP gateway creation joins that mapping; a target URL itself takes only the `xn--` form (see [Create Gateways](#2-create-gateways)). A host IDNA cannot convert for another reason than those below, such as one whose `xn--` form has a label longer than 63 characters, is refused with a dialog giving the reason, and no mapping is made. So is a host whose label mixes right-to-left and left-to-right letters, such as the Hebrew letter alef (U+05D0) followed by `a`: the reason names that label after a colon, `The input does not conform to the rules for BiDi code points: אa`. So is a host whose label holds a code point IDNA prohibits, such as a private-use character (U+E000) or the left-to-right mark (U+200E), and that reason names the label after a colon too: `A prohibited code point was found in the input: ` and then the label, such as `a` followed by U+E000.

Java converts by IDNA 2003, while browsers convert by UTS #46 (IDNA 2008), and for some hosts the two give different forms, or only browsers give one. **Add Domain** refuses such a host, with a dialog naming the character that causes it, and makes no mapping:

- a host holding `ß`, `ς`, a zero-width non-joiner (U+200C) or a zero-width joiner (U+200D): IDNA 2003 changes or drops these where browsers keep them, so it would turn `faß.de` into `fass.de`, another host, while a browser sends `xn--fa-hia.de`;
- a host holding a character Unicode assigned after version 3.2, the last IDNA 2003 knows, such as the Malayalam letter `ൺ` (U+0D7A) or an emoji: browsers convert it, IDNA 2003 cannot.

For such a host, add its `xn--` form as Proxy history shows it for the host's requests, such as `xn--fa-hia.de`. A host in its `xn--` form is taken as typed, and its requests find the mapping. A mapping an earlier version made from such a host under another form, such as `fass.de` from `faß.de`, is an ASCII host and stays as it is; remove it and add the `xn--` form.

A host holding a code point the Unicode version Java knows (15.0 on Java 21) has not assigned, such as U+0378, is refused with IDNA's own reason, such as `An unassigned code point was found in the input`, and no request for its `xn--` form, whatever else it holds. Browsers refuse a host holding a code point no Unicode version has assigned, such as U+0378, so Proxy history has no `xn--` form for it. A letter Unicode assigned after Java's version, such as U+2EBF0 from Unicode 15.1, counts as unassigned too, though browsers that know it convert it: for such a host, add the `xn--` form Proxy history shows.

Earlier versions could save one host under two spellings, as two mappings: in two cases, or in its own script and in its `xn--` form. When such a project loads, the records merge into one mapping under the lowercase host, in its `xn--` form:

- it holds the gateways of every record, each gateway once;
- it is enabled if any of the records was enabled;
- it keeps the rotation strategy of the record saved first;
- the extension output log names the merge, for example `Merged the domain mappings API.example.com, api.example.com into api.example.com: a host has one mapping whatever its case` or `Merged the domain mappings bücher.example, xn--bcher-kva.example into xn--bcher-kva.example: a host has one mapping, under the xn-- form requests carry it in`.

A lone mapping saved under a host in its own script loads under its `xn--` form, and the log names both: `Converted the domain mapping münchen.example to xn--mnchen-3ya.example, the form requests carry it in`. A mapping saved under a host **Add Domain** refuses, which earlier versions took, such as `faß.de` or a host with an emoji, still loads, under the host in lower case with its gateways, and the next save keeps it in the project, so nothing saved is lost. No request can match it, since requests carry a host in the `xn--` form browsers make, and the log warns of it, giving the reason Add Domain gives: `Kept the domain mapping faß.de, but no request can match it: The host faß.de holds ß (U+00DF). Browsers keep it in the xn-- form they send the host in, but the extension converts a host by IDNA 2003, which changes or drops it, so its mapping would not match the host's requests. Add the host's xn-- form instead, as Proxy history shows it. Remove Domain in Domain Mappings removes it.` You can pause it or remove it like any other mapping; **Add Gateway** refuses to add to it, giving the same reason. Removing it leaves its gateways in AWS.

The project file keeps the separate records until the mappings are next saved, which writes the one merged mapping: adding or removing a domain or gateway, changing a weight or strategy, or toggling the master switch saves them. Pausing or resuming the merged mapping before then updates every one of its records, so the next load gives the same result.

In **Configured Domains**, uncheck **Enabled** to pause just that domain. Recheck it to resume without losing the gateways, weights, or strategy. The setting is saved with the Burp project. New domains and mappings from older projects start checked. The master switch overrides every row but does not change its checkbox. A paused mapping passes new requests through unchanged; it does **not** block them or cancel requests already in flight. A checked mapping with no gateways is different: while the master switch is on, it blocks its domain's requests with the rotator's 502 (see [Verify](#4-verify)) and never sends them un-rotated. To reach the target directly, pause or remove the mapping.

To share these local settings with MCP, select **Allow MCP to list and change mappings** on this tab. No AWS credentials or connection are required for these two tools. `list_domain_mappings` reports the saved setting (`enabled`) and whether the master switch, mapping, and gateway count currently permit rotation (`effective`). A checked mapping with no gateways reports `effective: false`, as it rotates nothing, though it blocks its domain's requests. `set_domain_mapping_state` takes one domain from the list, in any case, and an explicit Boolean, and applies the change directly: the checkbox updates and the setting is saved with the project. Neither tool provisions gateways or turns on the master switch. With this opt-in, `test_aws_gateways` can also test every gateway of one mapping by `domain` (see step 5 of the MCP section above). This opt-in is separate from account inventory. The project saves it, and it is on again when the project opens if you left it on.

To import domains without creating gateways: right-click requests > **Send to AWS IP Rotator > Add Domain Mappings**. This creates empty domain entries you can wire up to gateways later. While the master switch is on, each one answers its domain's requests with the rotator's 502 until it has a gateway; pause it to reach the target directly meanwhile.

### 4. Verify

Send a request to a configured domain. In the extension output log you'll see:

```
[AWS IP Rotator] Request Rewritten:
  Original: https://api.example.com/v1/users
  Gateway:  https://abc123.execute-api.us-east-1.amazonaws.com/v1/v1/users
  Host Header: api.example.com -> abc123.execute-api.us-east-1.amazonaws.com
  SNI: abc123.execute-api.us-east-1.amazonaws.com (auto-set by Montoya API)
  HTTP version: HTTP/1.1 (as the client sent it)
  Strategy: ROUND ROBIN
```

The extension rewrites the host, path, Host header, and SNI automatically. Original paths and query parameters are preserved.

## How rotated requests are sent

The extension sends each rotated request to the gateway itself and answers the client with the gateway's response.

- **HTTP version:** the request goes to API Gateway in the HTTP version the client used: HTTP/1.1 (or HTTP/1.0) as
  HTTP/1.1, HTTP/2 as HTTP/2. Burp's project option *HTTP > HTTP/2 > Default to HTTP/2 if the server supports it* does
  not change this, so there is no setting to adjust, and HTTP/1.1-only tools (curl `--http1.1`, ffuf, sqlmap, scripted
  clients) read rotated responses just as browsers do.
- **Retry on another gateway:** when the chosen gateway gives no answer, the request is sent again through another
  gateway of the same domain mapping, chosen by the mapping's strategy and never one already tried, up to 3 gateways
  in all (fewer when the mapping has fewer). "No answer" means the send failed (a connection error, no response within
  60 seconds, or a gateway URL that cannot be used) or, through an `execute-api` stage URL, what came back did not
  come through API Gateway. Every response from API Gateway carries its request id (`x-amzn-RequestId` from a REST
  API, `apigw-requestid` from an HTTP API), so a response without one, such as Burp's own "An unknown error
  occurred." page with status 200, counts as a failed attempt.
- **Gateway responses are final:** any response that came through API Gateway, a 4xx or 5xx included, is passed to
  the client unchanged and never retried, because the target may already have acted on the request.
- **502 when every attempt fails:** the client gets `502 Bad Gateway` in its own HTTP version, as `text/plain`,
  naming each gateway tried as API id (region) with its error:

  ```
  AWS IP Rotator could not get a response through an API Gateway for this request.
  Gateways tried:
  - abc123defg (us-east-1): java.net.SocketException: Connection reset
  - xyz789hijk (eu-west-1): not an API Gateway response
  See Extensions > AWS IP Rotator > Errors in Burp.
  ```

  It is never a 200, and the request is never sent un-rotated to the target, even when the mapping has no gateway
  left to use at that moment.
- **502 when the mapping has no gateways:** with the master switch on, a request to a checked mapping that has no
  gateways gets the same kind of 502, saying so (`The domain mapping api.example.com has no gateways.`), and one line
  in **Errors** names the domain. The request is never sent. To reach the target directly, pause or remove the
  mapping; with the master switch off or the mapping paused, requests pass through unchanged.
- **Where failures are logged:** each failed attempt is one line in **Extensions > AWS IP Rotator > Errors** with the
  domain, the attempt (for example `attempt 1/3`), the gateway's API id and region, the cause (the exception's class
  and message, `no response`, or `not an API Gateway response`), the gateway URL, and whether the request was retried
  or the client got 502.
- **Gateway URLs** are normally the `execute-api` stage URLs the extension creates
  (`https://<api-id>.execute-api.<region>.amazonaws.com/<stage>`). Through any other URL (a custom domain name, an
  HTTP API's default stage, another proxy) the request-id check does not apply: any response is the answer and is
  relayed, never retried.
- **Redirects** from the gateway are passed to the client, not followed.
- **Where it shows in Burp:** the request to the gateway appears in Logger as a request from Extensions.
- Requests to a rotator gateway itself (the extension's own sends, and gateway tests) are never rotated again, even if
  the gateway's host is added as a domain mapping.

This needs **Burp 2026.4 or later**, the first release that lets an extension answer a request (the extension is
built against montoya-api 2026.7). On an older Burp the extension logs a warning at load and hands each rewritten
request back to Burp to send, as earlier versions did:

- Burp picks the upstream HTTP version itself: with its upstream HTTP/2 option on (the default), HTTP/1.1 clients get
  an unreadable `HTTP/2` response from rotated domains, so turn that option off in each project on an older Burp.
- The extension never sees the outcome, so a failed send is neither retried nor answered with the rotator's 502; the
  client gets whatever Burp makes of the failure, often its own "An unknown error occurred." page.
- A request whose mapping has no gateways, or no usable one, is sent to `aws-ip-rotator.invalid`, a name that never resolves, so it
  never reaches its target un-rotated. Burp answers it with its own error page instead of the 502.

## Stage Name Security

The extension blocks stage names that may trigger WAFs or security monitoring:

```
proxy, fireprox, api, aws, gateway, prod, production, dev, development,
test, staging, vpn, tunnel, forward, redirect, bypass, rotate, rotation,
security, pentest
```

Use neutral names instead: `v1`, `v2`, `release`, `alpha`, `beta`, `stable`. Stage names must match `[a-zA-Z0-9_-]+`.

## Troubleshooting

**Extension won't load** — Ensure Java 17+ is installed. Check **Extensions > Errors** for details.

**Requests not being rewritten** — Verify the master "Enable IP Rotation" checkbox is on, the domain is listed in mappings, and at least one gateway is assigned. Check the Output tab for logs.

**AWS connection fails** — Confirm IAM permissions (`apigateway:*`), verify credentials, and try explicit Access Key & Secret if default credentials aren't working.

**Stage name rejected** — The name is on the blacklist. Use `v1`, `v2`, `release`, `alpha`, or similar neutral names.

**502 Bad Gateway from AWS IP Rotator** — No gateway tried gave an answer. The body lists each gateway tried and its error, and **Extensions > AWS IP Rotator > Errors** has one line per attempt. Errors that keep naming the same gateway point to that gateway: test it with `test_aws_gateways` or remove it from the mapping. Errors spread over every gateway point to the network path from Burp (an upstream proxy, connection limits). A body saying the domain mapping has no gateways means the mapping is checked but empty: add a gateway to it, or pause or remove it to reach the target directly.

**403 `MissingAuthenticationTokenException` for `/` only** — A `HEAD`, `POST` or other non-`GET` request for the root path through a gateway made before gateways had ANY on `/`. Run **Update Gateway** on it with the target it already has (see [Create Gateways](#2-create-gateways)).

**403 from AWS** — Refresh the gateway list to confirm it still exists. Check AWS API Gateway quotas (600 per region default). Verify the gateway wasn't deleted from the AWS console.

## Notes

- **AWS costs**: API Gateway charges ~$3.50 per million requests after the free tier (first 1M calls/month on new accounts). Monitor your billing dashboard.
- **Limitations**: AWS API Gateway adds ~50-200ms latency per request. WebSocket upgrades are not supported. Rate limit is 10,000 req/s per region by default.
- **Security**: Use this tool only on systems you own or have explicit authorization to test. Misuse may violate the [AWS Acceptable Use Policy](https://aws.amazon.com/aup/) and lead to account termination.

## Credits & License

- Inspired by [fireprox](https://github.com/ustayready/fireprox) by [@ustayready](https://github.com/ustayready)
- Built on the [Burp Montoya API](https://portswigger.net/burp/documentation/desktop/extensions/montoya-api) by PortSwigger

Licensed under the [MIT License](LICENSE). For authorized security testing, penetration testing, bug bounty programs, and educational purposes only.
