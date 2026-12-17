# Contributing

Thank you for helping. Contributions are accepted under the project licence (Apache-2.0 OR MIT).

## Rules
1. **Developer Certificate of Origin.** Sign off every commit (`git commit -s`), certifying that you wrote the change
   or have the right to submit it (https://developercertificate.org/).
2. **Defensive only.** Red-team cases must be minimal and must not contain working malware, real credentials,
   real personal data or payloads aimed at a specific third-party system.
3. **No third-party model weights, no biometric data**, and no data under a licence incompatible with Apache-2.0/MIT.
4. **Every defence comes with a test** that fails without it. Every red-team case states the defence in its title
   (`<class> <family>: <attack> -> <defence>`).
5. **Zero runtime dependencies.** Only the Node.js standard library.
6. **Honest claims.** No "AI-proof", "unbreakable", "certified" or detection rates without published evidence.

## Before you open a pull request
```
npm test
npm run benchmark
```
Both must pass. Security bypasses go to SECURITY.md, not to a public pull request.
