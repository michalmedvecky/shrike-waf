# 0014 Release packages are signed keylessly with Sigstore

Status: proposed (W15, issue #185); needs approval from team 5 (owner of
the packages and C9) and the product owner (#185 gave key custody to the
product owner).

## Context

Spec 13.2 asks for signed release artifacts. Issue #185 left open how the
checksum file is signed and who keeps the key. A long-lived signing key
(GPG or a cosign key pair) must be generated, stored as a CI secret,
backed up, rotated and revoked if it leaks, and its public half
distributed out of band. Nobody on the teams is set up to hold it, and a
key in a repository secret can be used by anyone who can change a workflow
that reads it.

## Precondition

Before the first signed tag is pushed, the repository must have:

- a **tag ruleset** for `v*`: only the release managers named by the
  product owner may create them, and nobody may update or delete them;
- **branch protection on `main`**: changes only through reviewed pull
  requests, no force pushes, so `.github/workflows/packages.yml` is
  changed only by review.

Both are repository settings that only a repository admin (the product
owner) can make. Until they exist, a signature proves only that someone
with push access ran the workflow, and no `v*` tag is pushed.

The product owner confirms both exist on the issue for the first
release; the release manager checks that confirmation before pushing the
tag. The workflow itself also refuses to sign a tag whose commit is not
on `main`, since branch protection alone does not stop a tag on another
commit.

## Decision

- The release job of `.github/workflows/packages.yml`, run for a tag
  `vX.Y.Z`, signs `SHA256SUMS` with **Sigstore cosign, keyless**:
  `cosign sign-blob --bundle SHA256SUMS.sigstore.json`. Fulcio issues a
  short-lived certificate for the job's GitHub OIDC identity (the workflow
  file and the tag ref); the signature is logged in Rekor, the public
  transparency log. The bundle holds the certificate, the signature and
  the log entry.
- Operators check it with `cosign verify-blob`, naming the identity they
  expect: `https://github.com/michalmedvecky/shrike-waf/.github/workflows/packages.yml@refs/tags/vX.Y.Z`
  and the issuer `https://token.actions.githubusercontent.com`
  (docs/install.md). `gh attestation verify` checks the GitHub build
  provenance attestations of the same job as an alternative.
- No key exists, so there is no key custody: no secret in the repository
  or in CI. Only the release job gets `id-token: write`.
- The job makes a **draft** release. Publishing it is a person's step.
- An internal pre-release (workflow_dispatch on `main`,
  dev-docs/packaging.md) is signed the same way, with the identity
  `.../packages.yml@refs/heads/main`; it is a draft pre-release
  labelled not for production, and `docs/` never points at it.

## Consequences

- Nothing to store, rotate or revoke. Trust rests on GitHub's OIDC
  issuer, Sigstore's public instance (Fulcio, Rekor) and the protection
  of the workflow file and of `v*` tags: whoever can push a `v*` tag with
  a changed `packages.yml` can produce a valid signature, hence the
  precondition above.
- Verification needs `cosign` 3 (or `gh`) on the operator's host, and the
  identity check is part of the command; a command without it proves
  nothing. `sha256sum -c` alone still checks integrity of the download.
- Signing needs Sigstore's public services to be up at release time.
  Verification needs the bundle and Sigstore's trust root (which `cosign`
  fetches and caches), not the transparency log.
- No signed apt repository yet: operators download files. A repository,
  if added later, needs its own signing decision (apt cannot verify
  Sigstore signatures).
