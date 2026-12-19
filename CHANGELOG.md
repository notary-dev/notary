# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [SemVer](https://semver.org/).

## [0.1.0] - 2026-12-19

Tagged and released on GitHub; not yet on PyPI.

First public version: CAdES-T/LT signing with the DNIe or a software key, RFC 3161 timestamps, PAdES, parallel co-signatures and step-by-step verification with X.509 chain, TSA and OCSP checks.

### Added
- `notary verify --json`: prints the result as JSON (`verdict`, `exit_code`, `message` and one entry per signature). The exit code is unchanged and the JSON verdict always matches it.
- `notary web`: a local web interface for verification, signing, co-signing and DNIe diagnostics.
- English by default for the CLI and the web interface; Spanish with `--lang es` or `NOTARY_LANG=es`.
- CI (tests on Linux, Windows and macOS), ruff and mypy configuration, `SECURITY.md`, `CONTRIBUTING.md`.

### Changed
- The verifier now rejects a signer certificate that is a CA or whose KeyUsage does not allow signing.
- Chains: every candidate issuer with the same subject is tried (a decoy no longer hides the real one), `pathLenConstraint` is enforced, a chain with `nameConstraints` is `INDETERMINATE`, and intermediate CAs are checked with OCSP.
- PAdES: only signatures reachable from `/AcroForm` count (text that looks like a `/ByteRange` is ignored), and an earlier signature that covers only the first revision is flagged.
- The web interface builds its result from the verifier's structured report instead of parsing the printed text.
- The distribution is called `notary-dnie` (the command is still `notary`).

### Security
- Web: uploaded file names can no longer escape the work folder (path traversal) and cannot inject response headers.
- Web: requests are only answered for loopback host names (DNS rebinding) and every `POST` needs a per-run token (cross-site requests).
- Web: custom TSA URLs must be public `http(s)` addresses; the PIN guard counter is range-checked.
- OCSP requests: only `http(s)`, no redirects, 1 MiB cap, private and loopback addresses refused (`NOTARY_ALLOW_PRIVATE_URLS=1` to allow them).

### Fixed
- The web PIN guard endpoints called methods that do not exist when a card was connected.
- The web interface's test signer works from an installed package (certificates go to `~/.notary/test_certs`).
