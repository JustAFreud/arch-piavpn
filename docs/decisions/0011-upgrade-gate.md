# 0011: Upgrades and rollbacks are tested on every change

**Status:** Accepted

**Update (2026-12):** the token is no longer in the state file; it is kept in memory, in
`/run/piavpn/token.json`.

## Context
Users upgrade by pulling a new image and running `docker compose up -d`, and roll back by
naming an older date tag. If either breaks, they lose the gateway or the forwarded port. Some
then stop updating, and security fixes stop reaching them. Every merge to `main` is a release
(ADR 0010), so a change that breaks upgrades would ship with its own merge.

## Decision
- **The state file is the only thing carried across versions.** It holds only what can be
  fetched again (token, lease, resolved names), carries a schema `Version`, and a file of
  another version is ignored rather than misread (`internal/state`).
- **Each version's file is a fixture that must keep loading**
  (`internal/state/testdata/state-v1.json`). A format change needs a new `Version` and a new
  fixture; changing a field without one fails the test.
- **Every pull request runs an upgrade and a rollback** (`test/upgrade/run.sh`, in CI's
  end-to-end job). The test builds the published release's own commit as a test build, so it
  works with the fake PIA. Then it switches to the change and back, on one state volume. The
  server and forwarded port must carry over, with no new port requested. The fake PIA stays the
  same throughout, so only piavpn changes.
- **Date tags never move** (ADR 0010), so a rollback runs exactly the image that ran before.

## Alternatives considered
- **Migrations between state versions:** everything in the file can be fetched again, so
  ignoring an old file costs one new port at most. Migration code would be more code that only
  upgrades exercise.
- **Testing upgrades nightly only:** the release happens at merge, so a nightly test would
  find a broken upgrade after users had it.
- **Upgrading from a fixed old version:** users upgrade from the latest release, so that is
  what the test starts from.

## Consequences
- Pull requests depend on GHCR being reachable (to read the release); if it is down, re-run.
- The release's code runs with today's test setup: test-only settings (the fake PIA,
  `PIAVPN_TEST_*`) must stay backwards compatible, or the upgrade test fails for the wrong
  reason.
- Bumping `state.Version` changes the rollback check: the release then ignores the new file and
  gets a new port, which the test accepts.
