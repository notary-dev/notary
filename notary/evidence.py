"""Collects the signer's LTV evidence: certificate chain and OCSP response."""

from collections.abc import Callable

import requests
from asn1crypto import cms, pem
from asn1crypto import x509 as asn1_x509

from notary.cades.ltv import build_ltv_attributes
from notary.i18n import t
from notary.ocsp import OcspIndeterminate, OcspInvalid, fetch_ocsp_response

_MAX_CHAIN_LENGTH = 6


def ca_issuer_urls(cert: asn1_x509.Certificate) -> list[str]:
    """Download URLs of the issuer certificate (AIA, caIssuers method)."""
    urls: list[str] = []
    aia = cert.authority_information_access_value
    if aia is None:
        return urls
    for description in aia:
        if description["access_method"].native == "ca_issuers":
            location = description["access_location"]
            if location.name == "uniform_resource_identifier":
                urls.append(location.native)
    return urls


def _load_certificate(raw: bytes) -> asn1_x509.Certificate:
    if pem.detect(raw):
        _, _, raw = pem.unarmor(raw)
    cert = asn1_x509.Certificate.load(raw)
    _ = cert.native
    return cert


def _find_issuer(
    cert: asn1_x509.Certificate,
    candidates: list[asn1_x509.Certificate],
    get: Callable,
    timeout: float,
) -> asn1_x509.Certificate | None:
    """Looks for the issuer among the given certificates and, if absent, downloads it via AIA."""
    for candidate in candidates:
        if candidate.subject == cert.issuer:
            return candidate
    for url in ca_issuer_urls(cert):
        try:
            reply = get(url, timeout=timeout)
            reply.raise_for_status()
            downloaded = _load_certificate(reply.content)
        except (requests.RequestException, ValueError):
            continue
        if downloaded.subject == cert.issuer:
            return downloaded
    return None


def build_issuer_chain(
    leaf: asn1_x509.Certificate,
    extra_certs: list[asn1_x509.Certificate] | None = None,
    get: Callable | None = None,
    timeout: float = 10.0,
) -> list[asn1_x509.Certificate]:
    """Returns the issuers of ``leaf`` up to the root (excluding ``leaf``)."""
    if get is None:
        get = requests.get
    candidates = list(extra_certs or [])
    chain: list[asn1_x509.Certificate] = []
    current = leaf
    while current.issuer != current.subject and len(chain) < _MAX_CHAIN_LENGTH:
        issuer = _find_issuer(current, candidates, get, timeout)
        if issuer is None and chain:
            # The DNIe intermediate CAs carry no AIA pointing to their root: the root is the anchor
            # of trust, supplied by whoever verifies with --trust.
            break
        if issuer is None:
            raise RuntimeError(
                t(
                    "no se encuentra el emisor de '{subject}': "
                    "indica sus certificados con --chain o comprueba la AIA del certificado",
                    subject=current.subject.human_friendly,
                )
            )
        chain.append(issuer)
        current = issuer
    return chain


def collect_ltv_attributes(
    signer_cert: asn1_x509.Certificate,
    extra_certs: list[asn1_x509.Certificate] | None = None,
    get: Callable | None = None,
    post: Callable | None = None,
) -> list[cms.CMSAttribute]:
    """Signer's chain and OCSP as CAdES-LT unsigned attributes.

    Raises ``RuntimeError`` if the evidence cannot be gathered: a ``--ltv`` that cannot
    be honored must fail and not produce a signature that appears to be one.
    """
    chain = build_issuer_chain(signer_cert, extra_certs, get=get)
    if not chain:
        raise RuntimeError(t("el certificado del firmante es autofirmado: no hay nada que validar"))
    try:
        ocsp_der = fetch_ocsp_response(signer_cert, chain[0], post=post)
    except (OcspIndeterminate, OcspInvalid) as error:
        raise RuntimeError(
            t("no se ha podido obtener una respuesta OCSP válida: {error}", error=error)
        ) from error
    return build_ltv_attributes(chain, ocsp_der)
