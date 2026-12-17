# Release signing plan

Status: **plan**. Nothing has been released or signed yet.

1. **Build from a tag** in CI (GitHub Actions on a GitHub-hosted runner), with pinned action SHAs and no secrets
   other than the OIDC token.
2. **Artefacts:** source tarball, npm package tarball, `SHA256SUMS`, the benchmark record (`benchmark/results/*.json`,
   with its record digest) and a CycloneDX SBOM (empty dependency list apart from Node.js itself).
3. **Provenance:** Sigstore build-provenance attestation over every artefact (`actions/attest-build-provenance`);
   users verify with `gh attestation verify`. npm publish with `--provenance`.
4. **Release statement:** `SHA256SUMS` plus tag and commit, signed with the United Valuta release roots, the same
   k-of-n hybrid post-quantum roots used by United Valuta PQ (SLH-DSA + Ed25519, 2-of-3). The verification steps
   and public root keys are published with the first release.
5. **Tags** are signed. The default branch is protected: reviews required, no force-push.
6. **Reproducibility:** the package is plain TypeScript with no build step, so the tarball can be rebuilt and
   compared byte for byte from the tag.
