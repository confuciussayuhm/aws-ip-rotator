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

## Prerequisites

1. **Java 17+**
2. **Maven** (build from source)
3. **Burp Suite** Professional or Community, **2026.4 or later** (see [How rotated requests are sent](#how-rotated-requests-are-sent))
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

Click **Test Connection to AWS** to validate. Credentials are not stored by the extension.

#### Account inventory, creation and cleanup through Burp MCP (optional)

Load the matching `burp-mcp-server` extension in the **same Burp instance**. After a successful AWS connection, select **Allow MCP gateway inventory, creation and cleanup** in AWS Configuration. MCP calls then act directly, with no prompt in Burp. Reconnecting clears this opt-in. This uses the existing Burp MCP listener and an in-process JMX bean; no second port or AWS credentials in the MCP client are needed. Keep the listener on loopback, restrict who can access it, and do not expose the JVM management server to untrusted clients. API names and IDs are account data.

1. **Inventory:** `list_aws_gateway_regions` returns the SDK-supported regions in the connected partition, by API family. For `list_aws_gateways`, request each family (`REST` or `V2`, which covers HTTP and WebSocket APIs) in each returned region and follow `nextPosition` until null. This is AWS inventory, not the local domain-mapping list. A `targetUrl` filter (REST only) matches gateways by the rotator's naming: a filtered page covers up to 500 APIs and keeps only those named `aws_ip_rotator_<host with dots as underscores>` whose backend is that URL, so it stays fast however many other APIs the account holds. A gateway renamed, or made by another tool under another name, is not found by `targetUrl`; list without it to see every API. `ERROR` and `PARTIAL` mean coverage is incomplete; an inaccessible or disabled region is not an empty region.
2. **Rotator gateways:** `list_rotator_gateways` lists every rotator gateway in the account across the 16 regions of the Create Gateway form (or the `regions` you pass), with each one's backend `targetUrl` and `proxyUrl`. Pass `targetUrl` to check whether a gateway already exists for an endpoint. `targetUrl` matches gateways by the rotator's naming, like the check before creation: only APIs named `aws_ip_rotator_<host with dots as underscores>` are read and kept when their backend is that URL, so a region full of other APIs costs one inventory read. A gateway renamed, or made by another tool under another name, is found only by listing without `targetUrl`. A rotator gateway is any REST API with the shape this extension creates (the same rule as the AWS Gateways table), whoever created it and from whichever Burp project. Only `complete: true` means every region was read in full; a `PARTIAL`, `ERROR` or `TIMEOUT` region is not an empty one. No request is sent to the backend URL.
3. **Cleanup:** `delete_aws_gateways` takes 1 to 500 `{region, apiId}` pairs, so it can delete all rotator gateways or only some, and deletes them directly. It deletes each entire REST API, **including all stages**, not just a Burp table entry. Any other kind of API is refused (`REFUSED`, `NotARotatorGateway`); one that is already gone is reported `NOT_FOUND` and its table row is cleared. If a Burp domain mapping uses a gateway, deleting it also needs **mapping access** in the Domain Mappings tab, and the gateway is removed from those mappings. AWS allows about one REST API deletion every 30 seconds per region, so regions run in parallel and a large batch takes minutes: the call returns within 25 seconds, and `get_aws_gateway_deletion_progress` follows the run to `COMPLETE`. Check for custom domains and other consumers yourself. V2 APIs are inventory-only.

4. **Create:** `create_aws_gateways` takes one `targetUrl`, `regions` (one or more distinct regions from the Create Gateway form), optional `stageName` (default `v1`) and optional `addToDomainMapping` (default `false`). It creates the gateways directly, with no dialog. In each region it first reads the API list, 500 at a time, and inspects only the APIs named as this extension names a gateway for that host (`aws_ip_rotator_<host with dots as underscores>`), so the check stays fast however many other APIs the account holds. One whose backend is the same URL returns `EXISTS` with its API IDs and nothing is created; a gateway for the same URL made by another tool under another name is not detected. An incomplete read returns `UNVERIFIED` and nothing is created; otherwise it creates and returns `CREATED` with the API ID and proxy URL, or `FAILED` with the AWS error code. A `FAILED` entry with an API ID is an API whose stage did not deploy; delete it with step 3. The check is a point-in-time read, not an AWS uniqueness guarantee. New gateways appear in the AWS Gateways table. With `addToDomainMapping: true`, the target host's mapping gets one gateway in each requested region, whether the run created it or it already existed (a new mapping starts enabled). An `EXISTS` region contributes the first of its gateways that has a deployed stage, through that stage's URL, as a created one does; a region whose gateways have no stage is left out. A gateway already in the mapping is not added again, so `mapping.added` counts only new ones and running the same call twice adds 0; `mapping.gatewayCount` is what the mapping holds. This also needs **mapping access** in the Domain Mappings tab and is refused before any AWS call without it. The master switch is never changed. Only one creation runs at a time. The call returns within 25 seconds with `state` `RUNNING` or `COMPLETE`, `completed` out of `total` regions, and each region's status (`QUEUED`, `CHECKING` or `CREATING` while it runs). Creation continues in Burp after a `RUNNING` reply; follow it with `get_aws_gateway_creation_progress` until `COMPLETE`.

5. **Test:** `test_aws_gateways` sends one `GET` (or `HEAD`) through each of 1 to 32 `gatewayUrls`, all at once, with an optional `path` appended to the stage path as real rotated traffic is, and optional `headers` (up to 20 `"Name: value"` lines, such as a cookie; only their names are echoed back). Each gateway reports `RESPONDED` (the target answered; its HTTP status, timing and the start of the body, plus `targetAwsError` when the target is itself an API Gateway that answered with an error), `AWS_ERROR` (the rotator gateway answered itself, with its error type) or `NO_RESPONSE`. It can also test every gateway of a domain mapping by `domain`, which needs **mapping access** instead. The test ignores the master switch and mapping state, changes nothing, and its requests show in Burp's Logger.

The AWS principal needs API Gateway control-plane `apigateway:GET` for connection testing and inventory (including REST resources and integrations for endpoint matching), `apigateway:POST` and `apigateway:PUT` for creation (import and deployment), and `apigateway:DELETE` for cleanup. Cleanup does not need create, update, tag, or invoke permissions.

### 2. Create Gateways

**From the AWS Gateways tab:**

1. Click **Create Gateway**
2. Enter the target URL (e.g. `https://api.example.com`)
3. Set the stage name (default: `v1`) — see [Stage Name Security](#stage-name-security) below
4. Choose a single region or check **Create in multiple regions** (use **Select All Regions** for all 16)
5. Click **Create** — gateways are provisioned in parallel (~2-3s regardless of count)

Other operations: **Refresh List** (scans all 16 regions in ~500ms), **Use Selected** (auto-adds gateway to domain mappings), **Update Gateway**, **Delete Gateway** (multi-select supported).

**From the context menu (mass setup):**

1. Select requests in Proxy history, Site map, etc.
2. Right-click > **Send to AWS IP Rotator > Create Gateways**
3. Review extracted domains, choose regions and stage name
4. Click **Setup** — a progress dialog tracks each operation with a **Cancel** button

### 3. Configure Domain Mappings

In the **Domain Mappings** tab:

1. **Add Domain** — enter the target domain (e.g. `api.example.com`)
2. In the right panel, **Add Gateway** — paste or enter the gateway URL; region and weight are auto-detected
3. Repeat to add gateways from additional regions
4. Choose a **Rotation Strategy** (Round Robin / Random / Weighted Random)
5. Check **Enable IP Rotation** (master switch) to activate routing

In **Configured Domains**, uncheck **Enabled** to pause just that domain. Recheck it to resume without losing the gateways, weights, or strategy. The setting is saved with the Burp project. New domains and mappings from older projects start checked. The master switch overrides every row but does not change its checkbox. A paused mapping passes new requests through unchanged; it does **not** block them or cancel requests already in flight.

To share these local settings with MCP, select **Allow MCP to list and change mappings** on this tab. No AWS credentials or connection are required for these two tools. `list_domain_mappings` reports the saved setting (`enabled`) and whether the master switch, mapping, and gateway count currently permit rotation (`effective`). `set_domain_mapping_state` takes one exact domain from the list and an explicit Boolean, and applies the change directly: the checkbox updates and the setting is saved with the project. Neither tool provisions gateways or turns on the master switch. With this opt-in, `test_aws_gateways` can also test every gateway of one mapping by `domain` (see step 5 of the MCP section above). This opt-in is separate from account inventory and is off when the extension loads.

To import domains without creating gateways: right-click requests > **Send to AWS IP Rotator > Add Domain Mappings**. This creates empty domain entries you can wire up to gateways later.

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
- **No answer:** when the gateway sends no response (connection failure, timeout after 60 seconds, or a gateway URL
  that cannot be used), the client gets `502 Bad Gateway` with a short plain-text body from AWS IP Rotator, and the
  cause is logged in **Extensions > AWS IP Rotator > Errors**. The request is never sent un-rotated to the target.
  Any response from API Gateway, its own errors included, is passed to the client unchanged.
- **Redirects** from the gateway are passed to the client, not followed.
- **Where it shows in Burp:** the request to the gateway appears in Logger as a request from Extensions.
- Requests to a rotator gateway itself (the extension's own sends, and gateway tests) are never rotated again, even if
  the gateway's host is added as a domain mapping.

This needs **Burp 2026.4 or later**, the first release that lets an extension answer a request. On an older Burp the
extension logs a warning at load and hands each rewritten request back to Burp to send, as earlier versions did. Burp
then picks the upstream HTTP version itself: with its upstream HTTP/2 option on (the default), HTTP/1.1 clients get an
unreadable `HTTP/2` response from rotated domains, so turn that option off in each project on an older Burp.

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

**403 from AWS** — Refresh the gateway list to confirm it still exists. Check AWS API Gateway quotas (600 per region default). Verify the gateway wasn't deleted from the AWS console.

## Notes

- **AWS costs**: API Gateway charges ~$3.50 per million requests after the free tier (first 1M calls/month on new accounts). Monitor your billing dashboard.
- **Limitations**: AWS API Gateway adds ~50-200ms latency per request. WebSocket upgrades are not supported. Rate limit is 10,000 req/s per region by default.
- **Security**: Use this tool only on systems you own or have explicit authorization to test. Misuse may violate the [AWS Acceptable Use Policy](https://aws.amazon.com/aup/) and lead to account termination.

## Credits & License

- Inspired by [fireprox](https://github.com/ustayready/fireprox) by [@ustayready](https://github.com/ustayready)
- Built on the [Burp Montoya API](https://portswigger.net/burp/documentation/desktop/extensions/montoya-api) by PortSwigger

Licensed under the [MIT License](LICENSE). For authorized security testing, penetration testing, bug bounty programs, and educational purposes only.
