# Release signing

Status: **in use since v0.1.2-preview.1** (2026-12-23). Its files were checked from a separate machine. Earlier versions
have no signed files.

## How it works
1. **A version tag starts the workflow** `.github/workflows/release.yml`. The tag must match `package.json` and point to
   a commit on `main`. Only repository admins can create `v*` tags, and an existing one cannot be moved or deleted.
2. **Test job:** runs the tests and the benchmark. It has read access only and cannot sign.
3. **Package job:** makes the source tarball straight from the commit, on a separate runner, and runs no code from this
   repository. (New from v0.1.3-preview.1; before that, testing and packaging were one job.)
4. **Sign job:** signs a build-provenance attestation for every file. It runs no code from this repository either.
   Signing is keyless: GitHub's identity token gets a short-lived certificate from Sigstore, so there is no signing key
   to store or steal. The attestation is recorded in a public log.
5. **Files:** the source tarball, the benchmark record and `SHA256SUMS`.

All actions are pinned to a commit.

## Check a release
```
gh release download <tag> --repo United-Valuta/uv-ai-defense --dir release
gh attestation verify release/uv-ai-defense-<tag>.tar.gz --repo United-Valuta/uv-ai-defense \
  --signer-workflow United-Valuta/uv-ai-defense/.github/workflows/release.yml --source-ref refs/tags/<tag>
```

## What this does and does not show
- It shows which workflow, repository, commit and tag made the file, and that the file has not changed since.
- It does not show that the code is free of mistakes.
- `SHA256SUMS` is made by the workflow itself. It catches a damaged download, not a compromised workflow.
- The benchmark record is output of the code in this repository. The signature shows where it was made, not that its
  results are right. You can run the benchmark yourself.
- It relies on GitHub and Sigstore. You can compare the tarball with the commit to check it without them.
  Note that `git archive` follows `.gitattributes`, which can leave out or change files; this repository has none today.

## Planned later
- A second, post-quantum signature over `SHA256SUMS` with the United Valuta release roots.
- An npm package.
