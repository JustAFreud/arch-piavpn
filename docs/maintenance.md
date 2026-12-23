# Maintenance guide

This guide is for whoever looks after the repository. It covers:
- where GitHub reports a problem;
- how to tell what failed;
- what to do about it.

Problems running the gateway itself are in `docs/troubleshooting.md`. How to change the code is
in `docs/development.md`.

## Where problems show up

| What you see | What it means | Section |
|---|---|---|
| An issue titled "Nightly: …", labelled `nightly` | A scheduled check failed. The issue closes itself when the check passes again. | Nightly checks |
| Issue #1, "Dependency Dashboard" | Renovate's list of dependency updates. It is always open; it is not a problem. | Dependency updates |
| A red check on a pull request | The change broke a gate, or a test was unlucky on GitHub's runner. | A pull request's checks fail |
| A failed "release" job in a ci run on `main` | The image was not published; `latest` is unchanged. | A release fails |
| No nightly runs for weeks | GitHub turned the schedule off. | Scheduled runs stop |

## Is it piavpn, or the test?

Most checks run piavpn against a fake PIA (`test/fakepia`). The fake has its own WireGuard
server and APIs, on GitHub's runners. A failure can be in piavpn, in the fake or the test
around it, or in the runner. Before changing piavpn:

1. **Read the `FAIL` lines.** They name the check, piavpn's state and its last error.
2. **Read the log under them.** Lines starting `vpn-1` are piavpn's; lines starting `fakepia-1`
   are the fake's.
   - If the fake reports errors, or keeps giving the same error for as long as the test waits,
     suspect the test first.
   - Example, December 2026: the soak test failed with
     `not recovered … last error 'addKey … HTTP 500'`. The fake's lines showed
     `gets 10.13.1.256 (err wglinux: invalid allowed IP)`: it had run out of addresses after
     254 keys. piavpn was retrying as it should, and the fix was in the fake.
3. **Traffic outside the tunnel is always real.** That means a `FAIL` line about a leak, or
   packets in a capture. It is a security problem whatever else failed: find the cause before
   merging anything else (`SECURITY.md`).
4. **Run it again.** In Actions, open the run and use "Re-run failed jobs", or
   `gh run rerun <run id> --failed`. A failure that does not repeat was probably the runner. One
   that repeats is real.

## Nightly checks

Each nightly issue's first line points here. `.github/workflows/nightly.yml` runs every night,
and by hand from Actions, nightly, Run workflow.
- Each check keeps one issue, labelled `nightly`, open while it fails.
- The issue gets a comment only when the finding changes, and closes when the check passes
  again.
- The issue links the run, and holds the check's output.

| Issue | What it means | What to do |
|---|---|---|
| Nightly: fuzzing found a failing input | 15 minutes per fuzz target found an input that crashes a parser or breaks one of its checks. | Download the run's `finding-fuzz-*` artifact, copy the input into the package's `testdata/fuzz/FuzzX/`, and `go test -run FuzzX/<name> ./internal/...` reproduces it. Fix the parser; the input stays as a regression test. |
| Nightly: govulncheck found a reachable vulnerability | A newly published Go vulnerability affects code piavpn calls. | Update the module (or Go, in `go.mod` and `tools.env`) to the fixed version; `make vuln` confirms it. |
| Nightly: the published image failed its checks | `latest` has a fixable HIGH or CRITICAL vulnerability, or its signature or attestations do not verify. | A vulnerability: merge Renovate's pending Arch base update (Renovate's Dependency Dashboard issue lists it; ticking it creates it at once), or bump `BASE_IMAGE`; the release follows once the image is 3 days old ("base image age"). A signature failure: treat it as a possible compromise, and compare the digest with the release run's summary. |
| Nightly: PIA's servers no longer pass the live checks | PIA changed its server list, signing key or certificates. | Run `make live` to see it; update `assets/` (the pinned key or CA) only after checking the change is genuine (`docs/security.md`, T15). |
| Nightly: the newest qBittorrent image changed or broke | Its scripts ask something new of the control API (the issue shows the difference), or the end-to-end test failed with it. | Read what changed in the image's scripts; make piavpn serve it; rewrite the fixture with `scripts/qbt-contract.sh binhex/arch-qbittorrent:latest --write internal/api/testdata/qbittorrent-contract.txt`. Until then, Compose's pinned image keeps working. |
| Nightly: the soak test found a leak, a stuck state or growing memory | Five hours of random faults found traffic outside the tunnel, a fault piavpn did not recover from within 5 minutes, or resources growing. | The `FAIL` line names the fault, piavpn's state and its last error. First check whether the fake PIA failed rather than piavpn ("Is it piavpn, or the test?", above). Reproduce with `make soak SOAK_DURATION=1h`, or longer for a failure late in the run. The run's `soak-metrics` artifact shows each fault's recovery time and resource use, for a trend. |
| Nightly: after a Docker restart, a container sent before the kill switch, or the gateway did not recover | The reboot test restarts the Docker daemon 5 times, as a host reboot does. A container that sends from its first instant had a send accepted before piavpn closed the network, or traffic was seen outside the tunnel, or a container took one of piavpn's ports, or the gateway did not become healthy again. | The `FAIL` line names the round and the check; the run's `finding-reboot` artifact has each round's timings (when piavpn closed the network, and when the first send came). The margin is tens of milliseconds, so a single failure that passes when the run is repeated with nothing changed may be a slow runner; a failure that repeats means piavpn now does more before it closes the network: look at what runs before the close in `runParent` (`cmd/piavpn/parent.go`). The test stops every container on the machine; run it elsewhere only on a machine where that is fine, with `PIAVPN_RESTART_DOCKER=yes test/reboot/run.sh`. |
| Nightly: the published image no longer works with PIA (canary) | With a real PIA account, the published image did not connect, forward a port, pass its health check, or send traffic out through PIA. Only when the canary is set up (below). | The issue has the failed steps and the log. Try `make live`, then the README's quick start with your own account; PIA may have changed its API (compare with `docs/troubleshooting.md`, "Tunnel"). |
| Weekly: the published binary does not rebuild identically | `piavpn` in `latest` differs from what its commit builds. | `scripts/check-reproducible.sh ghcr.io/justafreud/arch-piavpn:latest` locally. Different build information points at the toolchain or flags; identical information means the code differs, which may mean tampering. |

**Drills.** To check that a failing check really opens an issue, run the workflow by hand
with `drill` set:
- `contract-drift` adds a request to the contract fixture that the image does not send;
- `vulnerable-image` has Trivy scan an old Alpine release with known, fixable vulnerabilities.

The issue opens with `DRILL:` in its text. The next run without a drill closes it. Untick
`soak` for drills: the report waits for every check, and the soak test takes 5 hours.

### Live PIA canary

Optional: a nightly connection to PIA's real servers with a PIA account, which catches changes
to the token, addKey and port forwarding APIs, the parts `make live` cannot reach without
credentials. It is off until set up. Use a **dedicated** PIA account for it, never your own: its
password is stored in GitHub, and CI connects with it every night. To set it up, in the
repository's Settings:
1. Environments: create `pia-canary`, and limit its deployment branches to `main`.
2. In that environment, add the secrets `PIA_CANARY_USERNAME` and `PIA_CANARY_PASSWORD`.
3. Variables (Actions): add `PIA_CANARY` = `true`. Optionally `PIA_CANARY_REGIONS`, a
   `PIA_REGIONS` list (default `ca_vancouver,ca_toronto,ca_montreal`).

It runs `test/canary/run.sh` on the published image. Locally, with secret files made by
`make secrets`: `CANARY_SECRETS_DIR=./secrets test/canary/run.sh ghcr.io/justafreud/arch-piavpn:latest`.

## Dependency updates

Renovate keeps the dependencies current: Go modules, the tools in `tools.env`, the Arch base
image, qBittorrent's pinned image, and the GitHub Actions.
- **Schedule:** it opens pull requests before 6 am UTC on Mondays. Security fixes come at any
  time.
- **Issue #1, the Dependency Dashboard,** is its list of what is pending. It stays open.

- **Merged without you:** patch and digest updates once they are 3 days old, and the weekly
  Arch base image (its signature is checked), merge themselves once every check passes. Each
  one that changes the image is a release.
- **The Arch base image waits 3 days in its pull request.** Renovate has no release dates for
  images on ghcr.io, so CI does the waiting: the "base image age" check fails until Arch's
  signature of the new image has been in the Rekor transparency log for 3 days (its message
  says until when), and `.github/workflows/base-image-age.yml` re-runs it every 6 hours.
  Nothing to do: the pull request merges itself once it passes. "base image age" must stay a
  required check on `main`, or GitHub's auto-merge would not wait for it. A base image you
  pick by hand waits the same way; to ship a fix sooner, pick an Arch image at least 3 days
  old that has it.
- **Security updates wait for you.** Renovate opens them at once (label `security`), without
  the 3 days, so it does not merge them. Check that the new release is the one the advisory
  names, then merge. If nothing is urgent, let the release reach 3 days first.
- **Waiting for you:** other updates, and always the GitHub Actions and the images that build
  the release (BuildKit, its SBOM scanner): they run with the signing token or shape what is
  signed. Read the pull request (what changed upstream, and that the source is the project's
  own) and merge it when its checks pass. `scripts/renovate-check.sh` (in `make check`) fails if
  `renovate.json` would automerge them.
- **A `tools.env` update fails "tool version pins".** The tool's SHA-256 must change with its
  version, and Renovate cannot fetch it. On the pull request's branch, run
  `scripts/update-tool-pins.sh`, then commit and push.
- **Several updates at once** can go in one pull request, which makes one release instead of
  one per update:
  - `go get` the modules, then `go mod tidy`.
  - Change the `*_VERSION` lines in `tools.env`, then run `scripts/update-tool-pins.sh`.
  - Base image: change the tag and digest in the `Dockerfile`'s `BASE_IMAGE`. The digest comes
    from `docker buildx imagetools inspect ghcr.io/archlinux/archlinux:<tag>`.
  - Actions: change the commit SHA and the version comment. For the SHA, run
    `gh api repos/<owner>/<repo>/git/ref/tags/<tag>`; if it returns an annotated tag, follow
    that to its commit.

  After the merge, tick the dashboard's last box: Renovate looks again and drops what is done.
- **To get an update before Monday,** tick it on the dashboard.

## A pull request's checks fail

Open the failed check: the first error usually names the problem. `make check` runs most of
these locally, and `docs/development.md` lists the commands for the rest.

| Check | What it means | What to do |
|---|---|---|
| lint, unit tests, CodeQL | A code problem the tools or tests found. | Fix the code. The message names the file and line. |
| tool version pins | A version in `tools.env` changed without its SHA-256. | `scripts/update-tool-pins.sh` |
| threat model traceability | `docs/security.md` links a test that was renamed or removed, or a threat has none. | Update the link in `docs/security.md`. |
| dependency review, dependency licenses | A new dependency has a known vulnerability or a licence incompatible with GPL-3.0. | Use another version or another module. |
| known vulnerabilities | Go code calls something with a published vulnerability. | Update the module (`go get`, `go mod tidy`). |
| secret scan | Something that looks like a key or password was committed. | Remove it. If it was real, change it where it is used: it is in the history. |
| base image age | The base image was signed less than 3 days ago (the message says until when), or its signature does not verify. | A new image: wait; the schedule re-runs the check. "no transparency-log time": cosign or Arch's signature format changed, so see where `cosign verify` now reports the Rekor entry's time and update `scripts/base-image-age.sh`. A signature failure: stop and find out why. |
| image | The base image's signature failed, Trivy found a fixable HIGH or CRITICAL vulnerability, or a hardening check failed. | A vulnerability: a newer base image (Renovate's, or bump `BASE_IMAGE`). A signature failure: stop and find out why. |
| end-to-end, leak matrix, integration | The gateway misbehaved against the fake PIA, or on a real kernel. | Read the `FAIL` lines; see "Is it piavpn, or the test?" above. |

## A release fails

`latest` stays where it was, so users are not affected. The failed step names the gate, and
`docs/development.md`, "Releases", lists what each one means. Once the cause is fixed, merging
the fix releases again. So does rerunning the failed run, or Actions, ci, Run workflow on
`main`, which runs every gate before the release.

## Scheduled runs stop

- **The schedule switched off.** GitHub turns off scheduled workflows in a public repository
  after 60 days without activity. The workflow's page in Actions then shows a notice; turn it
  back on there. While `base-image-age.yml` is off, Renovate's base image pull request waits
  until something re-runs its "base image age" check: re-run it from the pull request's
  checks, or run `scripts/recheck-base-image-age.sh` with `GITHUB_REPOSITORY` set.
- **Runs come late.** Scheduled runs often start well after their set time, because GitHub delays
  them when it is busy. A run that never comes is the case above.

## What never needs renewing

- **No signing keys.** Releases are signed with the workflow's own identity (keyless signing)
  and published with its own token.
- **No stored secrets** except the optional canary's PIA account (in the `pia-canary`
  environment).
- **PIA's pinned key and CA** (`assets/`) change only if PIA changes them, and the nightly
  live check reports that.
- **qBittorrent's image** is pinned by digest in `compose.yaml`, and the nightly compatibility
  check reports changes in its newest release.

## On the development machine

- **A test suite was interrupted.** Running the suite again cleans up after itself. By hand:
  - `docker compose ls` lists the leftover projects, named `piavpn-…`;
  - `docker compose -p <name> down -v` removes one;
  - `sudo ip route del 198.51.100.10/32` and `sudo ip route del 198.51.100.11/32` remove the
    fake PIA's host routes;
  - `sudo iptables -S DOCKER-USER` shows the rule that keeps test traffic on this machine
    (`-i br-… ! -o br-… -j DROP`); `sudo iptables -D` with the rest of that line removes it.
- **The disk is filling up.** Test images, the build cache and qBittorrent's 2 GB image add up.
  `docker system df` shows where the space went. `docker builder prune` and
  `docker image prune` free it.
