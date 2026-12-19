"""OCSP client and verifier (RFC 6960) to check certificate revocation."""

import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from hashlib import sha1, sha256, sha384, sha512

import requests
from asn1crypto import x509 as asn1_x509
from cryptography import x509 as crypto_x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

from notary.i18n import t
from notary.netguard import guarded_post

_OCSP_REQUEST_TYPE = "application/ocsp-request"
_OCSP_RESPONSE_TYPE = "application/ocsp-response"

# Clock-skew margin and maximum accepted lifetime of a response without nextUpdate.
_CLOCK_SKEW = timedelta(minutes=5)
_MAX_AGE_WITHOUT_NEXT_UPDATE = timedelta(hours=24)

_HASH_BY_NAME = {
    "sha1": sha1,
    "sha256": sha256,
    "sha384": sha384,
    "sha512": sha512,
}


class OcspInvalid(Exception):
    """The certificate is revoked or the OCSP response is cryptographically invalid."""


class OcspIndeterminate(Exception):
    """No conclusive OCSP status could be obtained (network down, UNKNOWN, etc.)."""


def extract_ocsp_urls(cert: asn1_x509.Certificate) -> list[str]:
    """Extracts the OCSP URLs from the Authority Information Access (AIA) extension."""
    return list(cert.ocsp_urls)


def build_ocsp_request(
    signer_cert: asn1_x509.Certificate,
    issuer_cert: asn1_x509.Certificate,
    nonce: bytes | None = None,
) -> bytes:
    """Builds a DER OCSP request for ``signer_cert`` issued by ``issuer_cert``.

    With ``nonce`` it is added as an extension (RFC 6960 §4.4.1) to prevent replays.
    """
    crypto_signer = crypto_x509.load_der_x509_certificate(signer_cert.dump())
    crypto_issuer = crypto_x509.load_der_x509_certificate(issuer_cert.dump())
    builder = ocsp.OCSPRequestBuilder()
    builder = builder.add_certificate(crypto_signer, crypto_issuer, hashes.SHA1())
    if nonce is not None:
        builder = builder.add_extension(crypto_x509.OCSPNonce(nonce), critical=False)
    return builder.build().public_bytes(serialization.Encoding.DER)


def _verify_raw_signature(
    public_key,
    signature: bytes,
    data: bytes,
    hash_alg: hashes.HashAlgorithm | None,
) -> None:
    """Verifies an X.509/OCSP signature over ``data`` with ``public_key``."""
    if hash_alg is None:
        raise OcspInvalid(t("algoritmo de hash no especificado en la firma OCSP"))
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, data, padding.PKCS1v15(), hash_alg)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(hash_alg))
    else:
        raise OcspInvalid(t("tipo de clave pública del responder OCSP no soportado"))


def _verify_ocsp_responder_signature(
    resp: ocsp.OCSPResponse,
    crypto_issuer: crypto_x509.Certificate,
) -> None:
    """Verifies the OCSP response signature against the issuer or a delegated responder."""
    # 1. Check whether the response is signed directly by the issuing CA.
    try:
        _verify_raw_signature(
            crypto_issuer.public_key(),
            resp.signature,
            resp.tbs_response_bytes,
            resp.signature_hash_algorithm,
        )
        return
    except InvalidSignature:
        pass

    # 2. Look for a delegated OCSP Responder certificate included in the response.
    for candidate in resp.certificates:
        try:
            candidate.verify_directly_issued_by(crypto_issuer)
        except Exception:
            continue
        try:
            eku = candidate.extensions.get_extension_for_class(
                crypto_x509.ExtendedKeyUsage
            ).value
            if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
                raise OcspInvalid(
                    t("el certificado del responder OCSP delegado no tiene EKU id-kp-OCSPSigning")
                )
        except crypto_x509.ExtensionNotFound:
            raise OcspInvalid(
                t("el certificado del responder OCSP delegado no incluye ExtendedKeyUsage")
            )
        except ValueError as error:
            # Some servers (FreeTSA) send a responder with extensions that
            # the library cannot read: it cannot be validated, but it is not an attack either.
            raise OcspIndeterminate(
                t("no se puede leer el certificado del responder OCSP delegado ({error})", error=error)
            )
        try:
            _verify_raw_signature(
                candidate.public_key(),
                resp.signature,
                resp.tbs_response_bytes,
                resp.signature_hash_algorithm,
            )
            return
        except InvalidSignature:
            raise OcspInvalid(t("la firma de la respuesta OCSP delegada no es válida"))

    if not resp.certificates:
        raise OcspInvalid(
            t("la firma de la respuesta OCSP no coincide con el emisor y no incluye certificado delegado")
        )
    raise OcspInvalid(t("ningún certificado en la respuesta OCSP valida su firma"))


def _check_nonce(resp: ocsp.OCSPResponse, expected_nonce: bytes | None) -> None:
    """If a nonce was sent and the response carries a different one, it is a replayed response."""
    if expected_nonce is None:
        return
    try:
        received = resp.extensions.get_extension_for_class(crypto_x509.OCSPNonce).value.nonce
    except crypto_x509.ExtensionNotFound:
        return
    if received != expected_nonce:
        raise OcspInvalid(t("el nonce de la respuesta OCSP no coincide con el de la petición"))


def _check_freshness(resp: ocsp.OCSPResponse, now: datetime) -> None:
    """Checks that ``now`` falls within the response's validity period (RFC 6960 §4.2.2.1)."""
    this_update = resp.this_update_utc
    next_update = resp.next_update_utc
    if this_update > now + _CLOCK_SKEW:
        raise OcspIndeterminate(
            t("la respuesta OCSP es del futuro (thisUpdate {time})", time=this_update.isoformat())
        )
    if next_update is not None:
        if now > next_update + _CLOCK_SKEW:
            raise OcspIndeterminate(
                t(
                    "la respuesta OCSP está caducada (nextUpdate {time}): "
                    "podría ser una respuesta antigua repetida",
                    time=next_update.isoformat(),
                )
            )
    elif now - this_update > _MAX_AGE_WITHOUT_NEXT_UPDATE:
        raise OcspIndeterminate(
            t("la respuesta OCSP no indica nextUpdate y tiene más de 24 horas")
        )


def verify_ocsp_response(
    response_der: bytes,
    signer_cert: asn1_x509.Certificate,
    issuer_cert: asn1_x509.Certificate,
    eval_time: datetime | None = None,
    expected_nonce: bytes | None = None,
    now: datetime | None = None,
) -> str:
    """Validates a DER OCSP response and returns 'GOOD' or raises OcspInvalid/OcspIndeterminate.

    With ``now`` the response must be current at that instant
    (``thisUpdate <= now <= nextUpdate``). With ``expected_nonce`` a response whose
    nonce does not match is rejected; if the server returns no nonce it is accepted,
    because many servers do not support it, and then only the validity window is protected.
    Responses embedded in the signature (LTV) are validated without ``now``.
    """
    try:
        resp = ocsp.load_der_ocsp_response(response_der)
    except Exception as error:
        raise OcspIndeterminate(t("respuesta OCSP mal formada ({error})", error=error))

    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise OcspIndeterminate(
            t("el servidor OCSP devolvió estado {status}", status=resp.response_status.name)
        )

    crypto_signer = crypto_x509.load_der_x509_certificate(signer_cert.dump())
    crypto_issuer = crypto_x509.load_der_x509_certificate(issuer_cert.dump())

    if resp.serial_number != crypto_signer.serial_number:
        raise OcspInvalid(
            t("el número de serie de la respuesta OCSP no coincide con el del certificado")
        )

    alg_name = resp.hash_algorithm.name.lower()
    hash_fn = _HASH_BY_NAME.get(alg_name)
    if hash_fn is None:
        raise OcspIndeterminate(
            t("algoritmo de hash en CertID OCSP no soportado ({algorithm})", algorithm=alg_name)
        )

    expected_name_hash = hash_fn(issuer_cert.subject.dump()).digest()
    issuer_pubkey_bytes = issuer_cert["tbs_certificate"]["subject_public_key_info"][
        "public_key"
    ].contents
    # The ASN.1 BitString has 1 leading byte of unused bits (0x00).
    if issuer_pubkey_bytes.startswith(b"\x00"):
        issuer_pubkey_bytes = issuer_pubkey_bytes[1:]
    expected_key_hash = hash_fn(issuer_pubkey_bytes).digest()

    if resp.issuer_name_hash != expected_name_hash or resp.issuer_key_hash != expected_key_hash:
        raise OcspInvalid(
            t("el CertID de la respuesta OCSP no corresponde al emisor del certificado")
        )

    _verify_ocsp_responder_signature(resp, crypto_issuer)
    _check_nonce(resp, expected_nonce)
    if now is not None:
        _check_freshness(resp, now)

    status = resp.certificate_status
    if status == ocsp.OCSPCertStatus.GOOD:
        return "GOOD"
    if status == ocsp.OCSPCertStatus.UNKNOWN:
        raise OcspIndeterminate(
            t("el servidor OCSP informa de estado UNKNOWN para el certificado")
        )
    if status == ocsp.OCSPCertStatus.REVOKED:
        rev_time = resp.revocation_time_utc
        rev_str = rev_time.strftime("%Y-%m-%d %H:%M:%S UTC") if rev_time else t("desconocida")
        if eval_time is not None and rev_time is not None and rev_time > eval_time:
            # Revoked after the evaluation time (TSA or --at): the signature already existed.
            return "GOOD"
        raise OcspInvalid(
            t("el certificado está REVOCADO (fecha de revocación: {date})", date=rev_str)
        )

    raise OcspIndeterminate(t("estado de certificado OCSP desconocido ({status})", status=status))


def _query_ocsp(
    signer_cert: asn1_x509.Certificate,
    issuer_cert: asn1_x509.Certificate,
    eval_time: datetime | None,
    post: Callable | None,
    timeout: float,
) -> tuple[str, str, bytes] | None:
    """Queries the AIA responders and returns (status, url, DER response) or None."""
    if post is None:
        post = guarded_post
    urls = extract_ocsp_urls(signer_cert)
    if not urls:
        return None

    nonce = os.urandom(16)
    request_der = build_ocsp_request(signer_cert, issuer_cert, nonce=nonce)
    failures: list[str] = []
    for url in urls:
        try:
            reply = post(
                url,
                data=request_der,
                headers={
                    "Content-Type": _OCSP_REQUEST_TYPE,
                    "Accept": _OCSP_RESPONSE_TYPE,
                },
                timeout=timeout,
            )
            reply.raise_for_status()
            status = verify_ocsp_response(
                reply.content,
                signer_cert,
                issuer_cert,
                eval_time=eval_time,
                expected_nonce=nonce,
                now=datetime.now(UTC),
            )
            return status, url, reply.content
        except OcspInvalid:
            raise
        except (requests.RequestException, OcspIndeterminate) as error:
            failures.append(f"{url}: {error}")

    raise OcspIndeterminate(
        t("no se pudo verificar el estado OCSP: ") + "; ".join(failures)
    )


def fetch_ocsp_response(
    signer_cert: asn1_x509.Certificate,
    issuer_cert: asn1_x509.Certificate,
    post: Callable | None = None,
    timeout: float = 10.0,
) -> bytes:
    """Gets and validates a ``good`` OCSP response to embed it in the signature (LTV)."""
    result = _query_ocsp(signer_cert, issuer_cert, None, post, timeout)
    if result is None:
        raise OcspIndeterminate(t("el certificado no declara ninguna URL OCSP en su AIA"))
    return result[2]


def check_ocsp_revocation(
    signer_cert: asn1_x509.Certificate,
    issuer_cert: asn1_x509.Certificate,
    eval_time: datetime | None = None,
    post: Callable | None = None,
    timeout: float = 10.0,
) -> tuple[str, str] | None:
    """Queries the OCSP revocation status using the URLs in the AIA extension.

    Returns ``None`` if the certificate has no OCSP URLs in AIA, or ``("GOOD", url)``
    if the server confirms the certificate is valid. Raises ``OcspInvalid`` if it is
    revoked or ``OcspIndeterminate`` if no valid response can be obtained.
    """
    result = _query_ocsp(signer_cert, issuer_cert, eval_time, post, timeout)
    if result is None:
        return None
    return result[0], result[1]
