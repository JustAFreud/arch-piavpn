# 0010: Signed releases from main, gated again on the pushed image

**Status:** Accepted

## Context
Users run the image with `NET_ADMIN` in front of their downloads, and update it by pulling a
tag. They need to know an image came from this repository's reviewed code. Updates must reach
them without breaking what they run, and an old image must stay available to roll back to.

## Decision
- **One release workflow** (`.github/workflows/release.yml`), on `main` only, called as the last
  job of CI (`ci.yml`). It runs only once every CI gate has passed on the same commit, so a
  commit whose checks fail is never published. Called this way, the signing identity is still
  `release.yml@refs/heads/main`. It publishes when something that goes into the image changed
  since the published image (`scripts/release-needed.sh`; tests never reach it), and never moves
  `latest` back to an older commit. Renovate's weekly base image update is such a change, so
  security updates ship weekly. There is no scheduled rebuild: the base image and the package
  snapshot are pinned, so rebuilding a commit gives the same image.
- **Order of the steps:**
  1. verify the base image's signature, build, and push by digest, with no tag;
  2. pull the pushed digest back and run the pull-request gates on it: Trivy and
     `scripts/check-release-image.sh`;
  3. sign it with cosign, keyless;
  4. verify it as a user would (`scripts/verify-release.sh`), for up to a minute: the registry
     may not show a new signature at once;
  5. then tag it: `latest`, the date tag and the commit tag.

  A failed step leaves `latest` where it was.
- **Tags** (all three set together, after every gate):
  - `latest`;
  - `YYYYMMDD`, or `YYYYMMDD.N` for a later release the same day. A date tag is never reused.
    It is chosen after the push, when the package exists, so "not found" can only mean a free
    tag; any other registry error stops the release;
  - `sha-<commit>`.
- **Provenance:** BuildKit attaches an SBOM and SLSA provenance (`mode=max`) to the image index,
  so the signature on the index covers them. BuildKit and its SBOM scanner are pinned by digest
  in `tools.env`. The Dockerfile has no `# syntax=` line, so the program that reads it is the
  one inside that BuildKit (`scripts/dockerfile-check.sh`).
- **No third-party actions and no caches in the release job.** With `id-token: write`, every
  step could ask for the token that signs as this workflow. Tools, Go included, are binaries
  checked against `tools.env`; the only action is GitHub's own `checkout`, pinned by commit.
  Nothing is restored from the Actions cache, which other workflows on `main` write.
- **What reaches a release without a person:** Renovate automerges patch and digest updates
  after 3 days, and the signature-checked Arch base image weekly, once it is 3 days old (CI's
  base image age check: Renovate has no release dates for ghcr.io images); never the GitHub
  Actions or the build images (BuildKit, the SBOM scanner), nor a security update, which it
  opens at once, without the 3 days. `scripts/renovate-check.sh` enforces this.

## Alternatives considered
- **A signing key in a repository secret.** It could leak or need rotating, and users would
  have to fetch and trust the public key. Keyless signing ties the signature to the workflow
  file and branch instead.
- **GitHub artifact attestations only** (`gh attestation verify`): this ties verification to
  the GitHub CLI. cosign is the common tool for container images, and BuildKit's attestations
  travel with the image to any registry.
- **A weekly scheduled rebuild:** with the base and snapshot pinned, it would publish the same
  content under a new tag.
- **Docker Hub:** pull rate limits, and nothing gained over GHCR next to the repository.

## Consequences
- Users verify with cosign 3 or later (README, "Verifying the image").
- Each signature is public in the Rekor transparency log, with the workflow's identity. Releases
  are public anyway.
- An image whose later gates failed stays in the registry, unsigned and untagged, under its
  digest only. Nobody pulls it by a tag, and the failed run names its digest.
- A release starts only after the whole CI run on `main` (about as long as a pull request's).
  CI runs on `main` are never cancelled, since one may be publishing; a newer push waits.
- A vulnerability fixed in Arch reaches users within a week, through Renovate's base update.
  Merging that update early ships it at once; the nightly scan opens an issue when the published
  image has a fixable one.
