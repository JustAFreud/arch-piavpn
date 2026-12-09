# Development guide

This guide is for engineers working on arch-piavpn. It grows with the project.
The code tour, test layers and conventions sections are added as those parts are built.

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
| `make check` | every local gate: lint, race tests, govulncheck, secret scan, shellcheck, Dockerfile lint |
| `make test` | unit tests with the race detector, and the 85% coverage floor for security-critical packages |
| `make fuzz FUZZTIME=2m` | every fuzz target, for the given time each |
| `make cover` | coverage report in `coverage.html` |
| `make build` / `make image` | the binary in `bin/`, or the container image |
| `make hardening` | builds the image, starts the stack with test credentials, and checks the running containers' isolation (capabilities, read-only filesystem, no-new-privileges, seccomp, DNS, published ports) |
| `make integration` | integration tests on the real kernel (firewall, routing), in privileged throwaway containers |
| `make leak` | the leak matrix: puts the running gateway into each state and captures what leaves (needs tcpdump) |
| `make live` | checks against PIA's real servers, without credentials: the server list's signature and the pinned CA |
| `make secrets` | creates the PIA secret files, owned by root with mode 0400 |

## Adding a setting

1. Read it in `internal/config/config.go`, in the `load…` function for its area, with `parse`
   and a parser from `parse.go` (or a new one that returns an error saying what is expected).
2. Add the key to `knownKeys`, so it is not reported as a typo.
3. If it holds a credential, read it with `l.secret(...)`: it then comes only from a file and is
   wrapped in `Secret`, which never prints its value.
4. Add a valid case to `TestLoadValidSettings`, an error case to `TestLoadErrors`, and, if it takes
   free text, a parameter to `FuzzLoad` with an invariant in `checkInvariants`.
5. Document it in the README configuration table.

## Security changes and the threat model

A change that adds a risk, or a protection, updates the table in `docs/security.md` and links
the tests that prove the protection. `make threat-check` (part of `make check` and CI) fails if a
threat has no test, or if a linked test was renamed or removed. A protection delivered by a later
milestone is linked as `planned:M<n>` and replaced by real tests when that milestone lands.
