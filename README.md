# Administrative approval gate — isolated proof of concept

This is generic demonstration code. It contains no learner records, private repository references, credentials, production configuration, or actual reviewer keys. All evidence, identities, tasks and keys used in tests are synthetic. It is not a deployed approval system.

Run with Node.js 22+: `node --test gate.test.mjs`. There are no external dependencies.

The gate checks an independently pinned artifact digest, a task-specific challenge, an externally fixed obligation and defect inventory, and three distinct Ed25519 signatures over exactly the manifest bytes. Any missing requirement, unresolved defect or invalid signature rejects eligibility. The test harness generates temporary keys in memory. No candidate code is executed, and no network access or deployment occurs.

Trust boundary: the caller must obtain the trusted policy and public keys from a separate controller that the executor cannot modify. The controller must verify evidence content before signing, independently maintain the task/defect inventory, consume challenges atomically to prevent same-challenge replay, pin the actual bytes to be deployed, and exclusively control production deployment. This prototype does not implement those functions or attest scientific accuracy, reviewer independence, or control chat behavior. A signature authenticates a signed assertion; it does not prove that the assertion is true. The gate checks evidence digests, not evidence content. A malicious or mistaken trusted signer can still authorize a wrong assertion. A single party holding all private keys defeats role separation.

For production use, protect the public controller repository, keep private evidence and signing credentials outside it, and test in a separate staging environment. Do not connect real private records or production secrets to public repository workflows. Existing direct production deployment must be disabled or gated independently before an external approval gate can enforce deployment. Do not change existing deployment or permissions without authorization. Public repository metadata and owner identity may be publicly visible.
