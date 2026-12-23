# Changelog

## 0.1.2-preview.1
- New: `src/ai/ruleOfTwo.ts`, a plan fixed before untrusted data is read, with control arguments kept apart from data.
- New: `src/ai/outbound.ts`, a cap on what a URL can carry out, per URL and optionally per session.
- New: `reviewMcpServer` and `pinMcpServer` also cover server-level text. Pins made with `pinMcpTools` do not cover it and need a new approval. Resource lists can be approved per class; the decision is then `OK_DATA_ONLY`, because nobody has read that exact text.
- Stricter: names of descriptor fields are checked too. Tool arguments must be a plain object. `allowedHosts` needs `host:port` for a port other than 443.
- Release workflow with keyless signing added. No signed release yet.

## 0.1.1-preview.1
- Stricter validation of MCP tool descriptors and tool arguments. Tool lists pinned with an earlier version must be reviewed and approved again. Upgrading is recommended.
- README: roadmap and release-signing status clarified.

## 0.1.0-preview.1
- First public preview.
