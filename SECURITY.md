# Security policy

`notary` is an educational implementation. It has not been audited or certified, and it is not a substitute for AutoFirma or another qualified tool. Even so, reports of real vulnerabilities are welcome, especially anything that makes a forged or tampered signature verify as `VALID`.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting instead: **Security → Report a vulnerability** on <https://github.com/notary-dev/notary>. Include the version (`pip show notary-dnie`), the command you ran and, if possible, the smallest file that shows the problem. Expect an answer within a week or two; this is a small project run by two people.

## What counts

- A signature that is tampered, forged or untrusted but reported as `VALID` (exit code `0`).
- A way to make the web interface (`notary web`) read or write files outside its work folder, or be driven by another website.
- Leaking the DNIe PIN (logs, files, process list, the web API).

## Known limitations (not vulnerabilities)

- Revocation of intermediate certificates is not checked (OCSP is queried for the signer only), and `nameConstraints` and `pathLen` are not evaluated.
- OCSP and AIA URLs come from the certificates being verified, so verifying a hostile file makes the tool contact those addresses.
- `notary web` is meant for the local machine: it listens on `127.0.0.1` by default, only answers to loopback host names, and every request that changes something needs a per-run token. If you bind it to another address with `--host`, put your own authentication in front of it.
- PAdES verification parses the PDF with a minimal reader and rejects files it does not understand (for example, incremental updates after the last signature).
