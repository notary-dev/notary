# Security policy

`notary` is an educational implementation. It has not been audited or certified, and it is not a substitute for AutoFirma or another qualified tool. Even so, reports of real vulnerabilities are welcome, especially anything that makes a forged or tampered signature verify as `VALID`.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting instead: **Security → Report a vulnerability** on <https://github.com/notary-dev/notary>. Include the version (`pip show notary-dnie`), the command you ran and, if possible, the smallest file that shows the problem. Expect an answer within a week or two; this is a small project run by two people.

## What counts

- A signature that is tampered, forged or untrusted but reported as `VALID` (exit code `0`).
- A way to make the web interface (`notary web`) read or write files outside its work folder, or be driven by another website.
- Leaking the DNIe PIN (logs, files, process list, the web API).

## Known limitations (not vulnerabilities)

- Revocation of intermediate CAs is checked online only; a signature with embedded (LTV) evidence carries OCSP for the signer only. `pathLenConstraint` is enforced; a chain with `nameConstraints` is reported as `INDETERMINATE` because they are not evaluated.
- OCSP URLs come from the certificates being verified, so verifying a hostile file makes the tool contact them. Only `http(s)` is allowed, redirects are not followed, responses are capped at 1 MiB and private, loopback and link-local addresses are refused (set `NOTARY_ALLOW_PRIVATE_URLS=1` for a responder on a private network). The address is checked before the request, not pinned for it, so a DNS-rebinding responder is not fully excluded.
- `notary web` is meant for the local machine: it listens on `127.0.0.1` by default, only answers to loopback host names, and every request that changes something needs a per-run token. If you bind it to another address with `--host`, put your own authentication in front of it.
- PAdES: only signatures reachable from `/AcroForm` count; text that merely looks like a `/ByteRange` is ignored. Any change after the last signature, even a legitimate one (form filling, DSS), makes the file `INVALID`: allowed-changes analysis (DocMDP) is not implemented, so the tool fails closed. When a PDF has several signatures, an earlier one that covers only the first revision is flagged.
- Signatures inside compressed object streams are not supported and are rejected.
