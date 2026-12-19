# Security design and threat model

This document describes what arch-piavpn protects, from whom, and how each protection is tested.
To report a vulnerability, see `SECURITY.md`.

## What is protected

| Asset | Why it matters |
|---|---|
| **Real public IP address** | Seen by torrent peers and trackers if any traffic leaves outside the tunnel. |
| **DNS queries** | Reveal what is being downloaded, and the real IP to the resolver. |
| **PIA credentials** | Give full use of the PIA account. |
| **Forwarded port and port sync** | Tampering breaks incoming connections or points qBittorrent at the wrong port. |
| **qBittorrent WebUI** | Controls the client and its files. |
| **The host** | The gateway runs with `NET_ADMIN` and must not become a path to the host. |

## Adversaries

| Adversary | Can |
|---|---|
| **Compromised qBittorrent** (malicious torrent, client bug) | Run code inside the shared network namespace, as qBittorrent's user. |
| **Hostile network or spoofed PIA endpoint** | See and alter traffic outside the tunnel; impersonate PIA's API servers. |
| **Malicious LAN client** | Send any traffic to the host's published ports. |
| **Supply-chain attacker** | Tamper with the base image, packages, Go modules, tools or CI actions. |
| **Operator mistake** | Misconfigure compose, secrets, subnets or settings. |

## Threats, mitigations and tests

Every threat is linked to the tests that prove its mitigation. `make threat-check` (run in CI)
fails if a threat has no test, or if a linked test no longer exists. Links are:

- `go:<package>.<Test>`: a Go test or fuzz target;
- `hardening:<check>`: a check in `test/hardening/run.sh`, which runs against the live containers;
- `leak:<state>`: a state of the leak matrix (`test/leak/run.sh`), which puts the running
  gateway into that state, tries every way out from a container with qBittorrent's privileges,
  and records everything that leaves on the host side;
- `e2e:<section>`: a section of the end-to-end tests (`test/e2e/run.sh`), which run the whole
  gateway against the fake PIA over a real WireGuard tunnel;
- `ci:<job>`: a CI job in `.github/workflows/ci.yml` that blocks merging;
- `release:<job>`: a job in `.github/workflows/release.yml` that stops a release;
- `nightly:<job>`: a job in `.github/workflows/nightly.yml` that opens an issue when it fails.

STRIDE category: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure,
**D**enial of service, **E**levation of privilege.

| ID | STRIDE | Threat | Mitigation | Tests |
|---|---|---|---|---|
| T01 | I | Traffic leaves outside the tunnel while it is down, starting, reconnecting, broken, or while piavpn is not running. | Default-drop nftables policy and a routing table that ends in `unreachable`, installed before anything else; both stay in the kernel when piavpn stops or dies. | `go:internal/firewall.TestLiveEgressRules`, `go:internal/firewall.TestLiveFullBlockedSetStillDrops`, `go:internal/firewall.TestVerifyCatchesWeakenedRulesets`, `go:internal/netcfg.TestLiveRoutingDecisions`, `go:internal/netcfg.TestLiveAcceptedSocketKeepsTheMarkOfItsFirstPacket`, `go:internal/netcfg.TestLiveBindToEth0NeverUsesTheGateway`, `leak:config error`, `leak:connecting`, `leak:connected`, `leak:auth failed`, `leak:reconnecting`, `leak:wg0 deleted`, `leak:peer removed`, `leak:core killed`, `leak:stopped` |
| T02 | I | qBittorrent sends traffic before the kill switch is in place, or while it cannot be installed (after a host reboot Docker does not wait for the gateway to be healthy). | Closing the network is the first action of `piavpn run`: the routing, then the firewall, each attempted even if the other fails, so either alone holds; if neither can be installed the gateway exits, and Docker removes the namespace's interface. Otherwise qBittorrent waits for the gateway to be healthy. | `go:cmd/piavpn.TestCloseInstallsRoutingWhenTheFirewallFails`, `go:cmd/piavpn.TestCloseReportsAnOpenNetwork`, `go:cmd/piavpn.TestCloseWithAnEarlierTableIsNotOpen`, `go:cmd/piavpn.TestParentExitsWhenTheNetworkCannotBeClosed`, `go:cmd/piavpn.TestParentRetriesAPartlyClosedNetwork`, `leak:firewall cannot be installed`, `leak:no NET_ADMIN`, `go:cmd/piavpn.TestDaemonGoodSetupWaitsForShutdown`, `go:cmd/piavpn.TestDaemonRetriesClosingTheNetwork`, `leak:config error`, `leak:a container started with the gateway` |
| T03 | I | Traffic leaks over IPv6, which the tunnel does not carry. | IPv6 disabled in the namespace by sysctls, checked at startup; IPv6 dropped by the firewall. | `go:internal/preflight.TestProblems`, `hardening:vpn: IPv6 disabled`, `go:internal/firewall.TestLiveIPv6Dropped`, `go:internal/firewall.TestVerifyCatchesWeakenedRulesets` |
| T04 | I | DNS queries bypass the tunnel (Docker resolving through the host, hardcoded resolvers). | `dns: [127.0.0.1]` so Docker's resolver forwards only to piavpn, and the setup checks warn without it; all port-53 traffic redirected to the local forwarder, Docker's resolver's included, and its own port unreachable. The forwarder sends queries only through the tunnel (its mark has no way out of eth0) and answers SERVFAIL while the tunnel is down, never falling back to another resolver. | `hardening:vpn: dns setting is only the local forwarder`, `hardening:vpn: Docker's resolver forwards only to the local forwarder`, `go:internal/firewall.TestLiveDNSRedirect`, `go:internal/firewall.TestLiveQueriesToDockersResolverReachTheForwarder`, `go:internal/preflight.TestProblems`, `go:internal/dns.TestServfailWhileTheTunnelIsDown`, `go:internal/dns.TestAnswersThroughTheUpstream`, `e2e:DNS`, `e2e:DNS: plain DNS through the tunnel`, `e2e:DNS: PIA's resolvers`, `leak:connected`, `leak:stopped` |
| T05 | I | PIA credentials exposed through `docker inspect`, process lists or logs. | Credentials only from secret files; environment variables refused without echoing them; the `Secret` type prints `[redacted]` in every format, log and JSON; so do the PIA token and the port-forward payload and signature, which errors never include, even when a server echoes them back (every part of a secret 8 characters or longer is redacted from PIA's text in errors, a cut-short or partial echo included, and redirects are never followed). | `go:internal/config.TestSecretNeverPrints`, `go:internal/config.TestLoadErrors`, `hardening:vpn: no credentials in the environment`, `go:internal/pia.TestGrantNeverPrints`, `go:internal/pia.TestPortForwardErrors`, `go:internal/pia.TestServerCallErrorsNeverCarrySecrets`, `go:internal/pia.TestRedactText`, `go:internal/pia.TestTokenRequestDoesNotFollowRedirects` |
| T06 | I | Credentials readable by other users on the host. | Secret files owned by root, mode 0400 (`make secrets`); loose modes are warned about; the container can read only root-owned files. | `go:internal/config.TestLoadWarnings`, `go:internal/config.TestSecretPermissionDeniedExplainsFix` |
| T07 | T, E | A compromised qBittorrent, or another container in the vpn network, changes the firewall or routes, forges socket marks to bypass them, or sends raw frames (packet sockets) that no rule in the namespace sees. | No container there has `NET_ADMIN` (needed to change them) or `NET_RAW` (needed for marks and raw frames), and all run with no-new-privileges. Docker grants `NET_RAW` by default, so the README requires every added container to drop it. On Linux 5.16 and later, an egress filter on eth0 drops frames written through packet sockets (only the IP stack gives a packet a route), counts them, and the watchdog logs them; it does not see AF_XDP sockets (which also need `NET_RAW`), so dropping `NET_RAW` remains the rule. | `leak:connecting`, `leak:connected`, `hardening:qbittorrent: no NET_ADMIN`, `hardening:qbittorrent: no NET_RAW`, `hardening:qbittorrent: no-new-privileges is on`, `hardening:every container in the vpn network: no NET_RAW, no NET_ADMIN, no-new-privileges`, `hardening:the member check catches a container with Docker's defaults`, `go:internal/firewall.TestLiveEgressFilterDropsRawFrames`, `go:internal/firewall.TestVerifyEgressFindsChanges`, `leak:a container with NET_RAW`, `leak:egress filter deleted` |
| T08 | E | A bug in piavpn is used to gain more privilege or reach the host. | Only `NET_ADMIN`, no-new-privileges, Docker's seccomp profile, read-only root filesystem. | `hardening:vpn: effective capabilities are exactly NET_ADMIN`, `hardening:vpn: bounding set is exactly NET_ADMIN`, `hardening:vpn: no-new-privileges is on`, `hardening:vpn: seccomp filter is active`, `hardening:vpn: root filesystem is read-only` |
| T09 | T | Tampered base image. | Pinned by digest; its cosign signature is verified against Arch Linux's release pipeline before every build. | `ci:image` |
| T10 | T | Tampered developer or CI tools, or Go modules. | SHA-256 pins for every downloaded tool, checked against official checksums; `go.sum`; dependency review. | `ci:tool-pins`, `ci:dependency-review` |
| T11 | I, E | Known vulnerabilities in the image or in Go code. | Trivy image scan and govulncheck block merges; every night they run again, Trivy on the published image, and a finding opens an issue. | `ci:image`, `ci:vuln`, `nightly:published-image`, `nightly:vuln` |
| T12 | T, E | A compromised or misused CI workflow (action takeover, script injection, token theft). | Actions pinned by commit SHA; least-privilege tokens; credentials not persisted; zizmor and Scorecard. | `ci:workflow-security` |
| T13 | I | A secret is committed to the public repository. | gitleaks in a pre-commit hook and in CI. | `ci:secrets` |
| T14 | T | Hostile or malformed settings end up in firewall rules, routes or URLs. | Strict validation of every setting with limits; fuzzing checks that anything accepted stays in bounds. | `go:internal/config.FuzzLoad`, `go:internal/config.TestLoadErrors` |
| T15 | S | A spoofed PIA server list or API endpoint (MITM) steers the tunnel to an attacker. | The server list's signature is verified with PIA's pinned key before parsing. addKey and port forwarding trust only PIA's pinned CA, under the server's own name; a certificate from a public CA is refused, whatever name it covers. The token endpoint uses public CAs, and no PIA call follows a redirect. Bootstrap lookups use DoH to fixed addresses, and only public answers are allowed through the firewall. | `go:internal/pia.TestTamperedListsAreRejected`, `go:internal/pia.TestRealListVerifiesWithThePinnedKey`, `go:internal/pia.FuzzParseSignedServerList`, `go:assets.TestChecksums`, `go:assets.TestPIACA`, `go:internal/pia.TestAddKeyCertificates`, `go:internal/pia.TestTokenRequestDoesNotFollowRedirects`, `go:internal/pia.TestDoHFallsBackToTheNextUpstream`, `go:internal/pia.TestDoHLookup`, `go:internal/pia.TestPortForwardErrors`, `e2e:connect`, `e2e:port forwarding`, `nightly:live` |
| T16 | T, D | Hostile PIA responses exploit parser bugs. | Size limits and validation of every field; fuzzing of every parser. | `go:internal/pia.FuzzParseServerList`, `go:internal/pia.TestHostileContentIsRejected`, `go:internal/pia.TestFetchServerList`, `go:internal/pia.FuzzParseAddKey`, `go:internal/pia.TestAddKeyHostileAnswers`, `go:internal/pia.TestTokenErrors`, `go:internal/pia.FuzzParseAnswer`, `go:internal/pia.TestParseAnswer`, `go:internal/pia.FuzzParseSignature`, `go:internal/pia.TestParseSignatureHostile`, `go:internal/pia.TestParseBind`, `nightly:fuzz` |
| T17 | I, E | A LAN client reaches more than the WebUI, or the WebUI is exposed too widely. | Only the WebUI and listed ports are accepted on eth0, optionally from `WEBUI_ALLOWED_CIDRS`; the WebUI is published on a chosen host address. | `hardening:vpn: WebUI published only on the configured address`, `leak:connecting`, `leak:connected`, `go:internal/firewall.TestVerifyCatchesWeakenedRulesets` |
| T18 | I | The Docker network overlaps PIA's addresses and misroutes tunnel traffic. | Own subnet outside `10.0.0.0/8`, checked at startup. | `go:internal/preflight.TestProblems` |
| T19 | E | The operator runs the gateway privileged or without no-new-privileges. | Startup warns about extra capabilities and missing no-new-privileges. | `go:internal/preflight.TestProblems` |
| T20 | T, D | Something in the namespace abuses the control API: stops the tunnel, loops stop/start to churn through PIA's servers or lock the account, floods it with large, slow or many requests, or reaches it from a browser by DNS rebinding. | Listens on 127.0.0.1 only, closed to the LAN and the tunnel. Requests must name `127.0.0.1` or `localhost`. Optional basic auth (`compose.control-api-auth.yaml`), compared in constant time; the password is a secret file in the vpn container (qBittorrent's image takes it only from its environment); refusals are logged at most once a minute, without the credentials. Exact routes; bodies up to 1 KiB, headers up to 4 KiB, 5 s to send them, 16 connections. A stop keeps the network closed (nothing leaks; only qBittorrent's connectivity is lost, which a compromised qBittorrent could cause anyway). Requested connections are at least a minute apart, and never cut short the wait after refused credentials. | `go:internal/api.TestControlAPIRoutes`, `go:internal/api.TestPutVPNStatusRejectsBadBodies`, `go:internal/api.TestBasicAuth`, `go:internal/api.TestOnlyLocalHostNames`, `go:internal/api.TestSlowHeadersAreCutOff`, `go:internal/api.TestOversizedHeadersAreRefused`, `go:internal/api.TestOversizedBodyIsRefused`, `go:internal/api.TestConnectionLimit`, `go:internal/api.FuzzControlAPI`, `go:internal/supervisor.TestRequestedConnectionsAreSpaced`, `go:internal/supervisor.TestRequestsDoNotShortenTheAuthWait`, `e2e:control API and CLI`, `e2e:with basic auth on the control API`, `leak:stopped` |
| T21 | T | The firewall or routing is changed or removed at runtime, or a rule or route is added that takes traffic around the tunnel table. | A watchdog compares the live ruleset with the expected one every 30 s and restores it, never to a table older than the last one asked for; the live ruleset is also checked against the kill-switch invariants, which no accept in a verdict map and no table owned by another process passes. The routing check covers every rule and every route unmarked traffic can use (rule 0, the local, main and tunnel tables), not only piavpn's own: rule actions and suppressors are compared, and the main table may hold only the connected routes of the container's addresses. A repair that fails is reported by the health check until one succeeds. | `go:internal/firewall.TestLiveTamperIsRepaired`, `go:internal/firewall.TestRepairRestoresATamperedTable`, `go:internal/firewall.TestRepairNeverRestoresAnOlderSpec`, `go:internal/firewall.TestVerifyCatchesWeakenedRulesets`, `go:internal/firewall.TestLiveVerdictMapFailsVerify`, `go:internal/firewall.TestLiveOwnedTableIsReported`, `go:cmd/piavpn.TestWatchRoundRecordsFailedRepairs`, `go:internal/netcfg.TestLiveTamperIsRepaired`, `go:internal/netcfg.TestEnsureReplacesWrongRules`, `go:internal/netcfg.TestForeignRulesAreRemoved`, `go:internal/netcfg.TestStrayRulesAndRoutesAreRemoved`, `go:internal/netcfg.TestRuleActionsAndSuppressorsAreChecked`, `go:internal/netcfg.TestLiveBypassesAreDetectedAndRepaired`, `go:internal/netcfg.TestLiveRuleActionsAreRead`, `go:internal/netcfg.TestLiveExpectedRoutesAreNotDrift`, `leak:firewall table deleted`, `leak:catch-all routing rule deleted`, `leak:unreachable route deleted`, `nightly:soak` |
| T22 | D | The gateway exits or stalls on an error, leaving qBittorrent without a network. | piavpn never exits on errors (except when it cannot close the network at all, T02): a broken setup is reported and checked again; a parent process restarts the worker if it dies; a lost tunnel (no peer, stale handshake, `wg0` deleted) is reconnected; a server whose port forwarding or DNS keeps failing is left for another, at most every 30 minutes; Compose restarts qBittorrent into a new or restarted vpn container's network (`up -d`, `restart vpn`), and the troubleshooting guide covers a vpn container restarted alone; failed regions back off; PIA's addresses are remembered for when DoH is unreachable; port-forwarding failures are retried without touching the tunnel. | `go:cmd/piavpn.TestDaemonBadSetupStaysUpAndRechecks`, `go:cmd/piavpn.TestParentRestartsTheCore`, `go:cmd/piavpn.TestParentKeepsTryingToStartTheCore`, `go:internal/supervisor.TestBacksOffWhenEveryRegionFails`, `go:internal/supervisor.TestBadCredentialsWaitLong`, `go:internal/supervisor.TestStaleHandshakeReconnects`, `go:internal/supervisor.TestDeletedInterfaceIsRecreated`, `go:internal/supervisor.TestNoPortMeansAnotherServer`, `go:internal/supervisor.TestStaleBindMeansAnotherServer`, `go:internal/supervisor.TestFailingDNSMeansAnotherServer`, `go:internal/dns.TestFailingFor`, `go:internal/pia.TestCachedResolver`, `e2e:wg0 deleted`, `e2e:core killed`, `e2e:qBittorrent follows a new or restarted vpn container`, `e2e:failover: the first region's server refuses new keys`, `e2e:port forwarding: getSignature rejects the token (401)`, `e2e:port forwarding: PIA refuses the lease`, `go:internal/pia.TestBootstrapHTTP`, `go:internal/pia.TestDoHMakesANewConnectionPerLookup`, `e2e:PIA's token API fails, then recovers`, `nightly:soak` |
| T23 | S | A test build, which trusts the fake PIA's keys, is published: whoever has those keys could pose as PIA. | The fake's keys are loaded only by code behind the `fakepia` build tag, never in the default build; the test build says so in its version and log. CI checks the image it builds with `scripts/check-release-image.sh` (build tags, version, no fake server); the release workflow runs the same check on the pushed image before signing it or tagging it `latest`. | `ci:image`, `release:release` |
| T24 | I | The PIA token or the port-forward payload is read from the `/state` volume. | Only what can be fetched again is stored: never the credentials or the WireGuard key. The file is mode 0600, inside a volume only root in the container uses; in memory these values never print. A token is reused only for the account it was issued to. | `go:internal/state.TestFileIsPrivate`, `go:internal/state.TestSecretsNeverPrint`, `go:internal/pia.TestTokenSurvivesARestart` |
| T25 | E, I | PIA hands out a forwarded port that a service in the namespace listens on (the WebUI, the control API, an inbound port), so opening it on the tunnel exposes that service to the internet. | Those ports are reserved: a lease with one is never bound or opened, and is replaced. The forwarded port is accepted on `wg0` only, and closes before each new connection. | `go:internal/portforward.TestReservedPortIsReplaced`, `go:cmd/piavpn.TestReservedPorts`, `go:internal/supervisor.TestForwardsThePortWhileConnected`, `e2e:port forwarding: a port in use inside the gateway is never forwarded`, `e2e:port forwarding`, `leak:connected` |
| T26 | E, T | Something other than the operator uses the CLI's command socket (stop, start, reconnect). | It is in the vpn container's own `/run`, which qBittorrent's container does not share, and only root can open it (mode 0600). | `go:internal/api.TestListenSocket`, `go:cmd/piavpn.TestControlCommands` |
| T27 | E | qBittorrent's image turns on qBittorrent's `bypass_local_auth` when it sets the port, so requests from the namespace's loopback need no WebUI password. | By default only qBittorrent and piavpn share the namespace; the README warns that containers added there get the same access. The WebUI is reached from the LAN through `eth0`, which qBittorrent does not count as local, and never through the tunnel. A compromised qBittorrent gains nothing it did not already have. | `e2e:port forwarding`, `e2e:qBittorrent's image takes the forwarded port`, `leak:connected` |
| T28 | I | qBittorrent listens or announces outside the tunnel, or opens ports on the LAN's router with UPnP. | qBittorrent's image binds it to `wg0` and turns UPnP and random ports off, from the port the control API gives it. Even without that, the firewall lets nothing out except through the tunnel (T01) and nothing in from the LAN but the WebUI (T17). | `e2e:qBittorrent's image takes the forwarded port`, `leak:connected` |
| T29 | S, T, D, I | Hostile DNS traffic: forged or malformed upstream answers poison the cache or crash the forwarder; queries from the namespace use it for reflection, exhaust it, or carry data out (client subnet, other EDNS options). | Listens on 127.0.0.1 only. Queries are rebuilt (question and DNSSEC flags only) with random IDs; answers must match the ID and the question (names compared by ASCII case only), DoH upstreams are TLS-verified by name, and their redirects are never followed (one would send the query elsewhere, or in clear text); anything else is SERVFAIL and nothing is cached. Answers and other non-queries are never answered. Bounded cache (4,096 entries, TTL at most an hour), 256 UDP queries at once, 32 TCP connections, 4 s per query; failures logged once a minute, never with names. | `go:internal/dns.TestBadUpstreamAnswersGetServfail`, `go:internal/dns.TestDoHNeverFollowsRedirects`, `go:internal/dns.TestSameQuestionFoldsASCIIOnly`, `go:internal/dns.TestRefusals`, `go:internal/dns.TestCacheIsBounded`, `go:internal/dns.TestDoHChecksTheServerName`, `go:internal/dns.TestUpstreamFailuresAreLoggedOnceAMinute`, `go:internal/dns.FuzzQuery`, `go:internal/dns.FuzzUpstreamAnswer` |
| T31 | S, T | A tampered or look-alike image reaches users: a compromised registry or account, a build step or action that alters the image, or an image published under a similar name. | Releases come only from the release workflow on `main`. The base image's signature is checked before the build; the image is pushed under its commit tag, put through the pull-request gates again (Trivy, the release-build check), signed keylessly with the workflow's identity (recorded in the Rekor transparency log), and verified with its SBOM and provenance attestations, which the signature covers, before `latest` moves. That job runs no third-party actions and restores no cache, because every step could ask for the signing token. Renovate never automerges the actions or the build images, and its automerged updates wait 3 days. Users check an image with `scripts/verify-release.sh` (README), which resolves a tag once and prints the digest to pin. Every night the published `latest` is checked the same way; every week its binary is rebuilt from the commit it names and must match byte for byte. | `release:release`, `ci:tool-pins`, `nightly:published-image`, `nightly:reproducible` |
| T32 | D | qBittorrent's image changes what it asks of the control API, so the port stops syncing or the image restarts the VPN in a loop. | The requests and fields it uses are recorded in a fixture, read from the image's own scripts, and served by a test; every night the newest image is compared with the fixture (any difference opens an issue) and run end to end. Compose pins the image by digest, so a change reaches users only through a tested update. | `go:internal/api.TestQBittorrentImageContract`, `nightly:upstream` |
| T33 | D | An upgrade or rollback leaves the gateway down, or loses the forwarded port, so users put off updates, security fixes included. | Upgrading is changing the image and `docker compose up -d`; `/state` holds only what can be fetched again, with a schema version, and a file of another version is ignored, not misread. A fixture of each version's file must keep loading, and every pull request upgrades from the published release's code to its own and rolls back, keeping the server and port. Date tags never move, so a rollback is exact. | `go:internal/state.TestReadsVersion1Files`, `go:internal/state.TestMissingDamagedOrOtherVersion`, `ci:e2e` |
| T34 | I | qBittorrent's WebUI password is read from `.env`, or from qBittorrent's environment with `docker inspect`, where its image requires it. | The README says to keep `.env` readable only by its owner; `docker inspect` needs Docker access, which is root on the host already. It is set on qBittorrent's service only, so piavpn never has it, and qBittorrent's image does not log it. | `e2e:the WebUI password from .env` |
| T35 | I, E | piavpn's own exception for its calls to PIA while the tunnel is down (the bootstrap mark) opens a way out to more than the addresses those calls need. | One dialler makes every such call (DoH lookups of PIA's names, the token, the server list, addKey). It takes addresses only, never names, and adds each to the firewall's bootstrap set just before dialling it, or does not dial. The set is emptied at every connection attempt and once the tunnel is up. Names are resolved by DoH to the provider's fixed addresses, and only internet addresses are accepted (no private or special-purpose range), from DoH, the server list and the state file alike. Setting the mark needs `NET_ADMIN` (T07). | `go:cmd/piavpn.TestAllowingDial`, `go:internal/supervisor.TestAllowBootstrap`, `go:internal/supervisor.TestConnectsToTheFirstRegion`, `go:internal/pia.TestDoHLookup`, `go:internal/pia.TestIsPublicIPv4`, `go:internal/pia.TestCachedResolverFiltersTheStateFile`, `go:internal/pia.TestServerListRefusesSpecialAddresses`, `go:internal/portforward.TestLastServerIgnoresAnInvalidSavedServer`, `leak:connecting` |

T30 (qBittorrent's API key leaking) was retired with `QBT_PUSH`, the feature that needed the key:
piavpn now holds no qBittorrent credential.

## What each kill-switch layer guarantees on its own

The leak matrix removes each layer in turn and probes from a container with qBittorrent's
privileges, so these limits are tested, not assumed:

| Layer left | Internet | Docker host and Docker network | Restored by the watchdog |
|---|---|---|---|
| Firewall and routing | blocked | only WebUI replies | not needed |
| Routing only (firewall table deleted) | blocked (no route), except WebUI connections already open, to their client | reachable | within 30 s |
| Firewall only (routing rule or unreachable route deleted) | blocked (dropped) | blocked | within 30 s |

Removing a layer needs `NET_ADMIN` in the vpn container, which qBittorrent does not have (T07).
A container in the vpn network that keeps `NET_RAW` can write frames that go around both layers;
the egress filter drops those sent through packet sockets (T07).
Why routing alone allows the Docker network: `docs/decisions/0004-kill-switch.md`.

## Checking it yourself

**On a running gateway:**
- `docker compose exec vpn piavpn status`: `blocked:` counts the packets the firewall dropped
  on their way out of `eth0` since it was last loaded, and lists where the most of them were
  going. It should stay `0` (see `docs/troubleshooting.md`).
- `docker compose exec qbittorrent curl -s https://ifconfig.me` must print a PIA address, never
  your own.
- `docker compose exec vpn piavpn health` runs the same check as Docker's health check: the setup,
  the live firewall and routing against their invariants, the tunnel, the port and DNS.
- `docker compose exec vpn piavpn stop` takes the tunnel down. The same `curl` must then fail,
  because names do not resolve (`dig @8.8.8.8 example.com` gets SERVFAIL: every query goes to
  piavpn) and addresses have no route. `piavpn start` reconnects.

**The leak matrix** (`make leak`, on a development machine; see `docs/development.md`) starts
the stack against the fake PIA. It puts the gateway through every state: no configuration,
connecting, bad credentials, connected, `wg0` deleted, peer removed, core killed, stopped,
reconnecting, and each kill-switch layer removed in turn. In each state, a probe with
qBittorrent's privileges tries every way out:
- TCP, UDP and ICMP to the internet, the LAN and the VPN server directly;
- DNS to outside servers, and through a rewritten `resolv.conf`;
- IPv6;
- the Docker host;
- sockets bound to `eth0`;
- the socket marks the firewall trusts, and raw packets.

Meanwhile `tcpdump` on the host captures everything that leaves the vpn container outside the
tunnel. It needs `sudo` and `tcpdump`, takes about 15 minutes, and prints `ok` or `FAIL` for
every check. CI runs it on every pull request.

## Reporting a problem

Report vulnerabilities privately, through GitHub: **Security → Report a vulnerability** on the
repository, not as a public issue. `SECURITY.md` says what to include and how quickly fixes
follow.

## Design decisions behind these mitigations

- Kill switch design: `docs/decisions/0004-kill-switch.md`.
- DNS: `docs/decisions/0005-dns-forwarder.md`.
- Base image and signing: `docs/decisions/0006-base-image.md`.
- Security gates: `docs/decisions/0007-security-gates.md`.
- Container hardening and running as root: `docs/decisions/0009-container-hardening.md`.
