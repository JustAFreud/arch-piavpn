# 0008: Ubuntu 26.04 for development and CI, plus a kernel matrix

**Status:** Accepted

## Context
Development and CI should run the same OS, so results agree. The product's kill switch, routing
and WireGuard tunnel live in the host kernel, and users run a wide range of host kernels:
long-term-support distributions on 6.x kernels, and rolling distributions on 7.x.

## Decision
- Development VMs and CI run **Ubuntu 26.04 LTS** (`ubuntu-26.04` runners), the current LTS
  and GitHub's `ubuntu-latest`, supported to 2031.
- Kernel-sensitive tests (integration and the leak matrix, from milestone M2) run on **both**
  `ubuntu-26.04` and `ubuntu-24.04` runners, covering an older and a newer kernel.
  Lint and unit tests are kernel-independent and run once.
- The setup script supports 26.04 and 24.04, and is safe to re-run after a release upgrade.

## Alternatives considered
- **Stay on 24.04 only.** Supported to 2029, but its 6.8 kernel is further from what most users
  run, and it would only ever test one kernel.
- **Move to 26.04 only.** Loses coverage of older LTS kernels, where a nftables or routing
  difference could cause a silent leak.

## Consequences
- More CI minutes for the kernel matrix, but the costliest class of bug, a leak on some kernels,
  is tested where it happens.
- When the next LTS arrives, the matrix moves forward: newest LTS plus the previous one.
