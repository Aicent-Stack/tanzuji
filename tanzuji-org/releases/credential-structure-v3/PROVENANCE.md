# Provenance — tanzuji-org scenario credential structure v:3 release artifact

Published: 2026-12-24. Published by: RTTP & IQA Organization.

This package contains the public-side material of credential structure v:3 for the
tanzuji-org scenario: the root-signed v:3 Organ Authorization credential (role = forge,
root epoch 2026-12, root fingerprint f8374788dde0036a, seq_alloc [1, 10000],
intent_template rttp://*.tanzuji-org.iqa), the root public key, public-side verifier programs, and a
real public sample sealed record. No private key or signing-host code is included.

Credential structure v:3 pairs the two pillars under draft-li-rttp-iqa-addressing-04
§4.4 and §7: the rttp:// intent authority derives a 16-octet ROUTE_SHARD which is
the 16-octet subject of iqa://<ROUTE_SHARD>.forge.iqa, and a full 64-hex
canonical_digest commits the signed bytes. Five-step offline verification accepts
v:3 records; v:1/v:2 legacy records remain verifiable on their own four-step path
and are never mixed with v:3.

Specification: draft-li-rttp-iqa-addressing-04 (Independent Submission, submitted,
Provisional, under review). Public demonstration only: no standardization, adoption,
certification, joint ownership, or carbon accounting/certification/trading service.

Verify every file with: sha256sum -c SHA256SUMS
