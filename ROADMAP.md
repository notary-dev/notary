# Roadmap

Ideas for after the first public release, roughly in priority order. Nothing here is promised. What is already done is in [CHANGELOG.md](CHANGELOG.md).

## 1. Release
- Publish to PyPI as `notary-dnie` (`pip install notary-dnie`), tag `v0.1.0` and write the release notes. The package already builds (`python -m build`, `twine check`); it only needs the maintainers' go-ahead.
- Make the web interface's test signer work from an installed package (today it needs the repository's `tools/`).

## 2. Verifier hardening
- Check revocation of intermediate certificates, and evaluate `pathLen` and `nameConstraints`.
- Try every candidate issuer when several certificates share a subject.
- PAdES: only accept signature dictionaries reachable from `/AcroForm`; accept legitimate incremental updates after the last signature (DSS, form filling) and compare the revisions between signatures.
- Optional limits on the OCSP/AIA fetches (private addresses, redirects, response size).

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
