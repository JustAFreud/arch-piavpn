# Development guide

This guide is for engineers working on arch-piavpn: the development machine, the commands and
test layers, a tour of the code, and the conventions. How the gateway works is in
`docs/architecture.md`, and why it works that way is in `docs/decisions/`. What to do when a
nightly check, a pull request's checks or a release fail is in `docs/maintenance.md`.

## Development environment

The supported development machine is **Ubuntu Server 26.04 LTS on x86_64** (24.04 also works).
This matches the GitHub Actions runners, so local results and CI results agree. A dedicated VM is recommended:
- the tests create privileged containers, change firewall rules inside network namespaces,
  capture packets and inject network faults;
- membership of the `docker` group is equivalent to root.

Recommended VM size: 2 vCPU, 4 GB RAM, 40 GB disk, with bridged networking (useful for testing
the WebUI from another machine on the LAN).

### One-command setup

```bash
git clone https://github.com/JustAFreud/arch-piavpn.git
cd arch-piavpn
scripts/dev-setup-ubuntu.sh
```

The script is idempotent: re-run it after an Ubuntu release upgrade to restore the Docker and
GitHub CLI apt sources, which the upgrader disables. It verifies a pinned SHA-256 for every binary it downloads. It
installs:

| Tool | Used for |
|---|---|
| Docker Engine, buildx, compose (Docker's apt repo) | building the image, integration, E2E and leak tests |
| Go | building and unit, fuzz and race tests (`gcc` is required for `-race`) |
| golangci-lint | static analysis, including `gosec` |
| gitleaks, pre-commit | blocking secrets before they are committed |
| trivy | image and configuration vulnerability scans |
| cosign | verifying signed base images and releases |
| gh | GitHub CLI |
| tcpdump, nftables, wireguard-tools, iproute2, dnsutils, shellcheck | network, leak and script tests |

It also loads the `wireguard` kernel module now and at every boot. Containers share the host
kernel, so the module has to exist on the host.

After the script finishes:

```bash
newgrp docker          # or log out and back in, to pick up the docker group
gh auth login          # only needed to push or open pull requests
pre-commit install     # secret scan and formatting checks on every commit
make check             # runs the same gates as CI
```

### Updating pinned tool versions

Every tool version, and the SHA-256 of every downloaded binary, lives in one file: `tools.env`.
The setup script, the `Makefile` and CI all read it, so they cannot drift apart.

To update a tool:
1. Change its `*_VERSION` in `tools.env` (Renovate opens these pull requests automatically).
2. Run `scripts/update-tool-pins.sh` to fetch the matching SHA-256 from the project's official
   release checksums.
3. For Go, also update the `go` line in `go.mod`.

CI runs `scripts/update-tool-pins.sh --check` (also part of `make check`) and fails when a version
and its checksum disagree, so a version bump without its checksum cannot merge.

| Failure | Cause | Fix |
|---|---|---|
| `MISMATCH X_SHA256` | version changed but checksum not refreshed | run `scripts/update-tool-pins.sh` |
| `could not find the official checksum` | release has no linux/amd64 asset yet, or a network error | retry later; check the release page |
| `go.mod says go …` | `tools.env` and `go.mod` disagree | set both to the same version |
| `GITLEAKS_IMAGE is not v…` | gitleaks binary and CI image differ | update the image tag and digest |

## Everyday commands

Run `make help` for the full list. The most used ones:

| Command | What it does |
|---|---|
| `make check` | every gate that starts no test stack: lint, unused code, `make test`, govulncheck, secret scan, shellcheck, Dockerfile lint, the pins in `tools.env`, Renovate's rules, and the threat model's links. CI also checks licences, the image, and every suite below except `make live` and `make soak`, which run nightly |
| `make test` | unit tests with the race detector, and the 85% coverage floor for security-critical packages |
| `make fuzz FUZZTIME=2m` | every fuzz target, for the given time each |
| `make cover` | coverage report in `coverage.html` |
| `make build` / `make image` | the binary in `bin/`, or the container image |
| `make test-image` | the test image: piavpn built with `-tags fakepia`, which trusts the fake PIA's keys, plus the fake PIA server. Never publish it (`scripts/check-release-image.sh` rejects it) |
| `make e2e` | end-to-end tests against the fake PIA over a real WireGuard tunnel: connect, traffic, failover, a deleted `wg0`, a killed core, bad credentials |
| `make e2e-qbittorrent` | end-to-end with the real qBittorrent image: it takes the forwarded port, binds to `wg0`, is reachable through the tunnel, follows a new port, and is back on it after the vpn container is recreated or restarted; then with basic auth on the control API |
| `make hardening` | starts the stack (on the fake PIA) and checks the running containers' isolation (capabilities, read-only filesystem, no-new-privileges, seccomp, DNS, published ports) |
| `make integration` | integration tests on the real kernel (firewall, routing, WireGuard), in privileged throwaway containers |
| `make leak` | the leak matrix: puts the running gateway into each state and captures what leaves (needs tcpdump) |
| `make live` | checks against PIA's real servers, without credentials: the server list's signature and the pinned CA |
| `make upgrade` | upgrade and rollback as the README describes them: the published release's code (built as a test build), then this code, then the release again, on one state volume. The server and forwarded port must carry over. CI runs it with the end-to-end tests. The release's code runs with today's test setup, so keep test-only settings backwards compatible (`docs/decisions/0011-upgrade-gate.md`) |
| `make soak SOAK_DURATION=1h` | faults at random, one after another, for the given time (default 30m; nightly, 5h): every recovery must finish within 5 minutes, with no leak, forbidden actions still refused, and piavpn's goroutines, heap, open files and memory bounded. Each fault's recovery time and resource use go to `soak-metrics.tsv` (needs tcpdump, and netem for the network faults) |
| `make secrets` | creates the PIA secret files, owned by root with mode 0400, and copies the optional control API password from `.env` |

## The test stack and the fake PIA

Every suite that runs the whole gateway starts the real `compose.yaml` with
`test/lib/fakepia.yaml` on top (`test/lib/stack.sh`). `make hardening`, `make e2e-qbittorrent`
and `test/reboot` run qBittorrent's real image (2 GB); the others need only its place in the
network:

- **fakepia** (`test/fakepia/cmd/fakepia`) serves the token, the signed server list and DoH on
  443, addKey on 1337, and runs a real WireGuard server. Behind its tunnel address
  (10.13.128.1) a small web server answers with the caller's address, which proves a request
  came through the tunnel. It makes its own CAs and list key at its first start, keeps them
  for the next ones, and writes the public parts to a volume.
- **The gateway** is the test build, which reads those keys from `/fakepia` instead of using
  PIA's (`cmd/piavpn/fakepia_build.go`). It resolves PIA's real host names through the fake's
  DoH, so the code paths are the production ones.
- The fake serves on `198.51.100.10`, a documentation address that piavpn's checks accept as
  public, like PIA's. It is attached to the vpn network (`203.0.113.0/24`) at `203.0.113.10`,
  and `stack_up` adds a host route for `198.51.100.10` via that address. The gateway therefore
  reaches the fake through the Docker host, as it reaches PIA. A fake on the gateway's own
  network once hid a bug that dropped every reply from the internet before the tunnel was up.
- Test traffic stays on the machine. The probes send to addresses that are nobody's
  (documentation ranges), the fake forwards nothing that comes out of its tunnel, and
  `stack_up` puts up a fence: a rule in Docker's `DOCKER-USER` chain that drops what leaves the
  stack's network through any other interface. `stack_cleanup` removes it.
- What the fake can be told to break, and how, is at the top of
  `test/fakepia/cmd/fakepia/main.go`: settings, as extra `KEY=VALUE` arguments to `stack_init`
  (`FAKEPIA_FAIL_REGIONS=uk,nl`), and commands for the running fake
  (`docker exec <fakepia container> fakepia fail uk,nl`).

The same fake runs in-process in unit tests (`fakepia.New(t)`), with more failure switches.

The suites share their helpers, listed at the top of each file in `test/lib`:
- `check.sh`: `pass`, `fail`, `expect`, `wait_for SECONDS COMMAND...`, and `finish`, which
  prints the summary and sets the exit status.
- `stack.sh`: the stack, what `piavpn status` and the logs say, and the probe (`test/probe`)
  run from qBittorrent's place (`in_vpn`), from the internet's (`from_fakepia`), or as a
  stand-in for qBittorrent's listeners (`standin`).
- `capture.sh`: packet capture on the host, for the leak matrix and the soak test.

## A tour of the code

Every package is listed in `docs/architecture.md` (Code layout). To follow the gateway from
start to steady state, read in this order:

1. `cmd/piavpn/main.go`: the commands. `run` is the container's main process.
2. `cmd/piavpn/parent.go`: `run` closes the network, then starts `piavpn core` and restarts it
   whenever it exits. It never exits on errors itself, unless it cannot close the network.
3. `cmd/piavpn/daemon.go` (`runCore`): closes the network again and starts the watchdog
   (`killswitch.go`). Then it checks the setup (`check.go`: `internal/config` and
   `internal/preflight`) until it passes, and opens the inbound ports.
4. `cmd/piavpn/wiring.go`: builds the parts from the configuration and runs them together:
   - the supervisor;
   - the DNS forwarder;
   - the control API and the command socket (`internal/api`).

   piavpn's own calls to PIA while the tunnel is down all use one dialler, built here, which
   lets each address through the firewall just before dialling it (`piaDial`).
5. `internal/supervisor/supervisor.go`: the tunnel's state machine. Start at `Run`, then:
   - `connect`: `pickServer`, `register` (PIA's addKey), `bringUp` (`wg0` and the firewall),
     then `awaitHandshake`;
   - `monitor`, every 15 s while connected: the handshake, the forwarded port (`forwardPort`),
     and `recover`.
6. `internal/firewall/piavpn.nft.tmpl`: the whole kill switch, with a comment on every rule.
   `firewall.go` renders and applies it; `verify.go` checks the live table independently of the
   template.
7. `internal/portforward`: the port's lease (getSignature, then bindPort every 15 minutes).
8. `internal/dns`: the forwarder that answers on 127.0.0.1:53, and its upstreams.

The other commands each have a file: `health.go` (Docker's health check), `status.go`,
`check.go`, and `control.go` (`reconnect`, `stop`, `start`, `regions`).

Packages talk through small interfaces declared where they are used (`supervisor.Firewall`,
`supervisor.Tunnel`, `supervisor.PIA`). The tests swap in fakes there, and nothing
needs a mocking library.

## Conventions

- **Comments say why**, or what a reader cannot see from the code: a protocol detail, a
  failure the code guards against, a number's origin. They are short, in plain sentences.
- **Errors say what failed and what to do**, in the user's terms: "PIA refused the username or
  password; fix the secret files". Wrap with `%w`; never `%v` an error you return.
- **Secrets never print.** Credentials, tokens, payloads and API keys are `config.Secret`, which
  formats as `[redacted]`. A test that handles one checks it is absent from the logs.
- **Never exit on errors.** The gateway retries, reports and keeps the network closed. A
  container exit would leave qBittorrent without a network. The one exception is a network that
  cannot be closed at all (`errNetworkOpen`): then exiting is what closes it.
- **Test what can break.** Each failure mode in `docs/troubleshooting.md` has a test, at the
  lowest layer that can show it. Each protection in `docs/security.md` links its tests.
- **Test keys are made at runtime** (`crypto/rand`). Literal key-shaped strings trip the secret
  scan.
- `gofmt` and `golangci-lint` (`make lint`) must be clean; pre-commit runs both.

## Changing the state file

`/state/state.json` (`internal/state`) has a schema version, `state.Version`. A file with any
other version is ignored and replaced at the next save. That is safe because everything in it
can be fetched again:
- the cached addresses: from DNS again;
- the port lease: a new port.

It is also what makes a rollback safe: an older piavpn ignores a newer file.

- **Adding an optional field** (absent means "unknown"): no version change. Older versions
  ignore the field, and newer ones read old files without it.
- **Renaming, removing or changing a field's meaning:** raise `Version`. Upgrading may then
  cost a new port. That is acceptable, and simpler than migration code
  that runs once per user. If a change ever holds something that cannot be fetched again,
  write a migration from the previous version in `Load` and test it with a saved file of that
  version.
- **Each version has a fixture,** `internal/state/testdata/state-v<N>.json`, and a test that
  reads it (`TestReadsVersion1Files`). With a new `Version`, add a file and a test for it; the
  old test then checks the old file loads as empty. Changing a field without raising `Version`
  fails the test.
- Never store the PIA username or password, or the WireGuard private key.

## Adding a setting

1. Read it in `internal/config/config.go`, in the `load…` function for its area, with `parse`
   and a parser from `parse.go` (or a new one that returns an error saying what is expected).
2. Add the key to `knownKeys`, so it is not reported as a typo.
3. If it holds a credential, read it with `l.secret(...)`: it then comes only from a file and is
   wrapped in `Secret`, which never prints its value.
4. Add a valid case to `TestLoadValidSettings`, an error case to `TestLoadErrors`, and, if it takes
   free text, a parameter to `FuzzLoad` with an invariant in `checkInvariants`.
5. Document it in the README configuration table.

## Releases

`.github/workflows/release.yml` publishes `ghcr.io/justafreud/arch-piavpn`. It is the last job of
CI on `main`, so it runs only after every gate has passed on the same commit, and it publishes
when something that goes into the image changed since the published image
(`scripts/release-needed.sh`). To run it by hand: Actions, ci, Run workflow on `main`.
How it works and why: `docs/decisions/0010-release-pipeline.md`.

- **Nothing to do for a release:** merging the change is the release. The run's summary lists
  the tags and the digest.
- **When a release fails,** `latest` stays where it was. The failed step names the gate:
  - the base signature;
  - the release-build check;
  - Trivy: a fixable HIGH or CRITICAL vulnerability, fixed by a newer base image (merge
    Renovate's update, or bump `BASE_IMAGE`);
  - the signature or attestation check, after a minute of tries. If `scripts/verify-release.sh`
    passes on the digest that the run names, the registry was slow: rerun the failed job.
- **The image's tools:** BuildKit and its SBOM scanner are pinned by digest in `tools.env`
  (`BUILDKIT_IMAGE`, `SYFT_SCANNER_IMAGE`), and Renovate updates them.
- **Check a published image** with `scripts/verify-release.sh IMAGE`, as users do.

## Security changes and the threat model

A change that adds a risk, or a protection, updates the table in `docs/security.md` and links
the tests that prove the protection. `make threat-check` (part of `make check` and CI) fails if a
threat has no test, or if a linked test was renamed or removed.
