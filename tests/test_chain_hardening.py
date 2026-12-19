"""Chain rules (pathLen, nameConstraints, same-subject issuers) and limits on OCSP fetches."""

import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock

import requests
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from notary import netguard
from notary.verify import (
    VerificationIndeterminate,
    VerificationInvalid,
    _check_intermediates_revocation,
    verify_certificate_chain,
)


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _issue(subject, key, issuer_name, issuer_key, ca, path_len=None, name_constraints=None):
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_len), critical=True)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    if name_constraints is not None:
        builder = builder.add_extension(name_constraints, critical=True)
    cert = builder.sign(issuer_key, hashes.SHA256())
    return asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))


def _key():
    return ec.generate_private_key(ec.SECP256R1())


class ChainRuleTests(unittest.TestCase):
    def test_path_length_zero_is_respected(self):
        root_key, mid_key, low_key, leaf_key = _key(), _key(), _key(), _key()
        root = _issue("Root", root_key, _name("Root"), root_key, True)
        mid = _issue("Mid", mid_key, _name("Root"), root_key, True, path_len=0)
        low = _issue("Low", low_key, _name("Mid"), mid_key, True)
        leaf = _issue("Leaf", leaf_key, _name("Low"), low_key, False)
        with self.assertRaises(VerificationInvalid):
            verify_certificate_chain(leaf, [low, mid], [root])

    def test_path_length_allowing_the_chain_is_accepted(self):
        root_key, mid_key, low_key, leaf_key = _key(), _key(), _key(), _key()
        root = _issue("Root", root_key, _name("Root"), root_key, True)
        mid = _issue("Mid", mid_key, _name("Root"), root_key, True, path_len=1)
        low = _issue("Low", low_key, _name("Mid"), mid_key, True)
        leaf = _issue("Leaf", leaf_key, _name("Low"), low_key, False)
        chain = verify_certificate_chain(leaf, [low, mid], [root])
        self.assertEqual(len(chain), 4)

    def test_name_constraints_are_not_silently_ignored(self):
        root_key, mid_key, leaf_key = _key(), _key(), _key()
        root = _issue("Root", root_key, _name("Root"), root_key, True)
        constraints = x509.NameConstraints(permitted_subtrees=[x509.DNSName("example.org")], excluded_subtrees=None)
        mid = _issue("Mid", mid_key, _name("Root"), root_key, True, name_constraints=constraints)
        leaf = _issue("Leaf", leaf_key, _name("Mid"), mid_key, False)
        with self.assertRaises(VerificationIndeterminate):
            verify_certificate_chain(leaf, [mid], [root])

    def test_a_decoy_issuer_with_the_same_subject_does_not_hide_the_real_one(self):
        root_key, mid_key, decoy_key, leaf_key = _key(), _key(), _key(), _key()
        root = _issue("Root", root_key, _name("Root"), root_key, True)
        real = _issue("Mid", mid_key, _name("Root"), root_key, True)
        decoy = _issue("Mid", decoy_key, _name("Root"), root_key, True)
        leaf = _issue("Leaf", leaf_key, _name("Mid"), mid_key, False)
        for pool in ([decoy, real], [real, decoy]):
            chain = verify_certificate_chain(leaf, pool, [root])
            self.assertEqual(chain[1].dump(), real.dump())

    def test_intermediate_revocation_is_checked_and_the_anchor_is_not(self):
        root_key, mid_key, leaf_key = _key(), _key(), _key()
        root = _issue("Root", root_key, _name("Root"), root_key, True)
        mid = _issue("Mid", mid_key, _name("Root"), root_key, True)
        leaf = _issue("Leaf", leaf_key, _name("Mid"), mid_key, False)
        now = datetime.now(UTC)
        with mock.patch("notary.verify.check_ocsp_revocation", return_value=("GOOD", "u")) as ocsp:
            _check_intermediates_revocation([leaf, mid, root], now)
        self.assertEqual(ocsp.call_count, 1)
        self.assertEqual(ocsp.call_args.args[0].dump(), mid.dump())

        from notary.ocsp import OcspIndeterminate, OcspInvalid

        with mock.patch("notary.verify.check_ocsp_revocation", side_effect=OcspInvalid("revoked")):
            with self.assertRaises(VerificationInvalid):
                _check_intermediates_revocation([leaf, mid, root], now)
        with mock.patch("notary.verify.check_ocsp_revocation", side_effect=OcspIndeterminate("down")):
            with self.assertRaises(VerificationIndeterminate):
                _check_intermediates_revocation([leaf, mid, root], now)


class _Reply:
    def __init__(self, body=b"ok", status=200):
        self._body, self.status_code = body, status

    def iter_content(self, chunk_size):
        for start in range(0, len(self._body), chunk_size):
            yield self._body[start:start + chunk_size]


class NetGuardTests(unittest.TestCase):
    def test_private_and_loopback_addresses_are_refused(self):
        for url in ("http://127.0.0.1/ocsp", "http://192.168.1.10/", "http://169.254.169.254/", "http://[::1]/"):
            with self.assertRaises(netguard.UnsafeUrl, msg=url):
                netguard.check_url(url)

    def test_other_schemes_are_refused(self):
        for url in ("file:///etc/passwd", "ftp://example.org/", "gopher://x/"):
            with self.assertRaises(netguard.UnsafeUrl, msg=url):
                netguard.check_url(url)

    def test_the_override_allows_private_addresses(self):
        with mock.patch.dict("os.environ", {netguard.ALLOW_PRIVATE_ENV: "1"}):
            netguard.check_url("http://127.0.0.1/ocsp")

    def test_unresolvable_names_are_left_to_the_request(self):
        netguard.check_url("http://ocsp.notary.test/responder")

    def test_redirects_are_not_followed(self):
        with mock.patch("requests.post", return_value=_Reply(status=302)) as post:
            with self.assertRaises(netguard.UnsafeUrl):
                netguard.guarded_post("http://ocsp.notary.test/")
        self.assertFalse(post.call_args.kwargs["allow_redirects"])

    def test_oversized_responses_are_refused(self):
        big = _Reply(b"x" * (netguard.MAX_RESPONSE_BYTES + 1))
        with mock.patch("requests.post", return_value=big):
            with self.assertRaises(netguard.UnsafeUrl):
                netguard.guarded_post("http://ocsp.notary.test/")

    def test_a_normal_response_is_returned_with_its_body(self):
        with mock.patch("requests.post", return_value=_Reply(b"payload")):
            reply = netguard.guarded_post("http://ocsp.notary.test/")
        self.assertEqual(reply._content, b"payload")

    def test_unsafe_url_is_a_request_exception(self):
        """So the OCSP code treats it like any network failure (INDETERMINATE)."""
        self.assertTrue(issubclass(netguard.UnsafeUrl, requests.RequestException))


if __name__ == "__main__":
    unittest.main()
