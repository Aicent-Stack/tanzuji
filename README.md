# tanzuji — public scenario release artifacts

Two LIVE scenarios on the RTTP & IQA two-pillar addressing model, published as
public-side release artifacts preserving their credential structure versions verbatim:

- `releases/credential-structure-v1-v2/` — carbon-metering result sealing (`tanzuji/*`,
  formerly `meter/*`), with the original `meter-2026-12-21-01` credential (v:1) and
  the v:2 `tanzuji-2026-12-23-01` credential (`seq_alloc [1, 10000]`), and the current v:3 paired credential `tanzuji-2026-12-24-v3-01` (`intent_template rttp://*.tanzuji.iqa`).
- `tanzuji-org/releases/credential-structure-v1-v2/` — carbon-methodology declaration
  sealing (`tanzuji-org/*`), with the v:1 and v:2 root-signed credentials and the current v:3 paired credential `tanzuji-org-2026-12-24-v3-01`.

Each directory carries the sealed release tarball, `SHA256SUMS` and `PROVENANCE.md`.
All bytes are public material only: root public key, root-signed Organ Authorization
credentials (role = `forge`, root epoch `2026-12`, root fingerprint `f8374788dde0036a`),
public-side verifier programs and a sample sealed record where available. No private
key or signing-host code is published here.

The authoritative archive of record and live ledger live at
https://iqa.org/downloads/#scenarios and
https://iqa.org/attestations/release-attestations.json .
Specification: draft-li-rttp-iqa-addressing-04 (Independent Submission, submitted,
Provisional, under review), sections 8.2.1, 8.2.2 and 6.5. This is a working
demonstration artifact, not standardization, adoption, certification, joint ownership,
or a carbon accounting, certification or trading service.

Verify every package with `sha256sum -c SHA256SUMS`.
