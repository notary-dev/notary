# Roadmap

Ideas for after the first public release, roughly in priority order. Nothing here is promised. What is already done is in [CHANGELOG.md](CHANGELOG.md).

## 1. Release
- Publish `0.1.0` to PyPI as `notary-dnie` (`pip install notary-dnie`). The tag and the GitHub release exist; what is missing is registering the trusted publisher on PyPI (project `notary-dnie`, repository `notary-dev/notary`, workflow `publish.yml`, environment `pypi`) and re-running the failed `Publish to PyPI` workflow. See "Releasing" in `CONTRIBUTING.md`.

## 2. Verifier hardening
- Evaluate `nameConstraints` (today a chain that uses them is `INDETERMINATE`).
- Revocation of intermediate CAs also for signatures with embedded (LTV) evidence.
- PAdES: accept legitimate incremental updates after the last signature (DSS, form filling) by analysing allowed changes; support signatures in compressed object streams.
- Pin the resolved address for OCSP requests (today it is checked just before connecting).

## 3. Features
- **PAdES-LT / LTA:** write the `/DSS` dictionary with chain and OCSP, and archive timestamps; allow `--ltv` with PAdES.
- **Visible PAdES signature** on a chosen page and position.
- **CAdES-LTA** (`archiveTimeStamp`) and nested countersignatures.
- **ECDSA** signers (the DNIe uses RSA, but other eIDs do not).
- **DocMDP** permissions, so later allowed changes (form filling) do not count as tampering.

## 4. Known problems
- DNIe Remote (phone as reader) fails at the PIN step; see "Known limitations" in `docs/DESIGN.md`.
- The PIN counter cannot see attempts made by other programs.

## Out of scope
`notary` is an educational implementation: it will not be audited or certified, and is not a replacement for AutoFirma or other qualified tools.
