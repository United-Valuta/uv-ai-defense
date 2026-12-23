# Release signing

Status: **prepared, not used yet**. The workflow is in `.github/workflows/release.yml`. No release has been signed so far.
This page and the README change only after a real release has been verified from a separate machine.

## How it works
1. **A version tag starts the workflow.** The tag must match `package.json` and point to a commit on `main`.
2. **Build job:** runs the tests and the benchmark and makes the files. It has read access only and cannot sign.
3. **Sign job:** checks the checksums and signs a build-provenance attestation for every file. It runs no code from
   this repository. Signing is keyless: GitHub's identity token gets a short-lived certificate from Sigstore, so there
   is no signing key to store or steal. The attestation is recorded in a public log.
4. **Files:** the source tarball, the benchmark record and `SHA256SUMS`.

All actions are pinned to a commit.

## Check a release
```
gh release download <tag> --repo United-Valuta/uv-ai-defense --dir release
gh attestation verify release/uv-ai-defense-<tag>.tar.gz --repo United-Valuta/uv-ai-defense \
  --signer-workflow United-Valuta/uv-ai-defense/.github/workflows/release.yml --source-ref refs/tags/<tag>
```
This shows which workflow, repository and tag made the file. It does not show that the code is free of mistakes.

## Planned later
- A second, post-quantum signature over `SHA256SUMS` with the United Valuta release roots.
- Signed tags and a protected default branch.
- An npm package.
