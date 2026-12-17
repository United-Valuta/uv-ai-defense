# Status matrix

Generated from the internal evidence register (public view). Status scale: **proven** = machine-checked proof, **tested** = automated tests in an internal lab, **designed** = design and partial code, **planned** = not built. "Live" means in use in a United Valuta product.

| Area | Status | Live | What it means |
|---|---|---|---|
| BENCHMARK | tested | no | United Valuta keeps a growing internal red-team benchmark of AI-enabled attacks. It runs in a lab and is not an external certification. |
| KYC-CAPTURE-GATE | tested | no | Identity checks are designed so that injected video, replays or virtual cameras send a case back or to a person; the gate itself never approves. |
| KYC-DEVICE-WIRING | tested | no | Device checks are being built into identity verification. They are tested in a lab, not yet on real phones or in the live app. |
| LIVENESS-PAD-ENGINE | tested | no | A United Valuta-built live-capture check is in development. It is tested on synthetic data only and is not in use. |
| LIVENESS-CALIBRATION | planned | no | Calibration on real-world data is planned. |
| MAD | designed | no | Detection of morphed passport photos is in research. It is not in use. |
| UV-FACE-EMBEDDER | designed | no | United Valuta is training its own face-matching model from scratch on its own synthetic data. It is research and not in use. |
| DEEPFAKE-LAYERS | tested | no | Defence against deepfakes is designed in layers so that one convincing fake is not enough. Not all layers are live. |
| UVA-INJECTION | tested | no | The United Valuta assistant is designed to treat web and document text as information, and it cannot change your account without your confirmation. The assistant is not live yet. |
| AGENT-IDENTITY | tested | no | AI agents get their own identity and limited mandates. They never make purchases for users, and outside agents are not allowed in the first phase. |
| PRIVILEGED-ACTIONS | tested | no | Internal high-risk actions are designed so that a fake video call or cloned voice can never authorise them. |
| PHISHING-IMPERSONATION | tested | no | United Valuta never asks for your password, code, recovery phrase or passkey outside the app. |
| SYBIL-BOTS | tested | no | Automated abuse is limited with signals and budgets that are tested in a lab. |
| SUPPLY-CHAIN | tested | no | Changes are checked automatically for common supply-chain risks. |
| THREAT-INTEL | tested | no | United Valuta follows public research on AI-enabled attacks and on cryptography continuously. |
| AI-CRYPTANALYST-POLICY | designed | no | Cryptography choices assume that attackers use AI too: different mathematics in hybrid, and fast switching if an algorithm weakens. |

No item is independently audited or certified. Several areas listed here are not part of this open repository (identity verification, risk scoring, models); they appear so the overall status stays honest.
