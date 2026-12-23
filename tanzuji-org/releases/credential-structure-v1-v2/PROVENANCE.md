# Provenance — tanzuji-org scenario credential structure release (v:1 / v:2)

Published: 2026-12-24. Published by: RTTP & IQA Organization.

This package contains the public-side artifacts of the tanzuji-org scenario across two
credential structure versions. All bytes are public material only: the root public
key, root-signed Organ Authorization credentials (role = forge, root epoch 2026-12,
root fingerprint f8374788dde0036a), public-side declaration/verification programs,
and a sample sealed record where available. No private key, no signing-host code,
and no internal path or endpoint appears in this package.

Version history (append-only; older bytes are preserved verbatim):
- credential structure v:1: original root-signed Organ Authorization credential,
  without seq_alloc or seal_seq. Sealed records derive
  iqa://<sha256(canonical_record)[:32]>.forge.iqa from the signed bytes.
- credential structure v:2: root-signed credential with seq_alloc [1, 10000] and
  monotonic seal_seq inside the canonical signed bytes. The verifier refuses any
  record outside the allocation offline. Address derivation is unchanged from v:1.

The two versions are distinctverification paths selected by credential serial. They are
not interchangeable and must not be mixed during offline verification. Legacy
v:1 credentials remain published so previously issued receipts stay verifiable;
v:1 credentials issue no new seals.

Specification: draft-li-rttp-iqa-addressing-04 (Independent Submission, submitted,
Provisional, under review), sections 8.2.1, 8.2.2 and 6.5. This is a public
demonstration artifact, not standardization, adoption, certification, joint
ownership, or a carbon accounting, certification or trading service.

Verify every file with: sha256sum -c SHA256SUMS
