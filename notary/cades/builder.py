"""Builds a CMS/CAdES-BES signature using the given signer."""

from collections.abc import Callable
from datetime import UTC, datetime
from hashlib import sha256

from asn1crypto import cms, core, tsp

from notary.cades import ltv as _ltv  # noqa: F401  (registers the CAdES-LT attributes on import)
from notary.i18n import t
from notary.signer.base import Signer


def _signing_certificate_v2_attribute(certificate: core.Asn1Value) -> cms.CMSAttribute:
    """Creates the attribute that binds the signed attributes to the certificate (RFC 5035)."""
    certificate_hash = sha256(certificate.dump()).digest()
    signing_certificate = tsp.SigningCertificateV2(
        {"certs": [{"cert_hash": certificate_hash}]}
    )
    return cms.CMSAttribute(
        {"type": "signing_certificate_v2", "values": [signing_certificate]}
    )


def _build_signer_info(
    content: bytes,
    signer: Signer,
    timestamper: Callable[[bytes], bytes] | None,
    ltv_provider: Callable[[], list[cms.CMSAttribute]] | None,
    include_signing_time: bool = True,
) -> cms.SignerInfo:
    """Creates the ``SignerInfo`` of a signer: signed attributes, signature and timestamp."""
    certificate = signer.get_certificate()
    document_digest = sha256(content).digest()
    signing_time = datetime.now(UTC).replace(microsecond=0)

    attributes = [
        cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [document_digest]}),
    ]
    if include_signing_time:
        attributes.append(
            cms.CMSAttribute(
                {
                    "type": "signing_time",
                    "values": [cms.Time(name="utc_time", value=signing_time)],
                }
            )
        )
    attributes.append(_signing_certificate_v2_attribute(certificate))
    signed_attributes = cms.CMSAttributes(attributes)

    # CMS signs SignedAttrs encoded as SET OF (0x31), not as [0] (0xa0).
    signed_attributes_der = signed_attributes.dump(force=True)
    if not signed_attributes_der.startswith(b"\x31"):
        raise ValueError(t("Los atributos firmados no tienen la codificación DER SET OF esperada."))
    signature_digest = sha256(signed_attributes_der).digest()
    signature = signer.sign_hash(signature_digest)

    signer_info_fields = {
        "version": "v1",
        "sid": {
            "issuer_and_serial_number": {
                "issuer": certificate.issuer,
                "serial_number": certificate.serial_number,
            }
        },
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": signed_attributes,
        "signature_algorithm": {"algorithm": "sha256_rsa"},
        "signature": signature,
    }
    if timestamper is not None:
        # The timestamp covers the signature value (RFC 3161 over SignerInfo.signature).
        token = cms.ContentInfo.load(timestamper(signature))
        unsigned_attributes = [
            cms.CMSAttribute(
                {
                    "type": "signature_time_stamp_token",
                    "values": [token],
                }
            )
        ]
        if ltv_provider is not None:
            unsigned_attributes.extend(ltv_provider())
        signer_info_fields["unsigned_attrs"] = cms.CMSAttributes(unsigned_attributes)
    return cms.SignerInfo(signer_info_fields)


def build_cades_bes(
    content: bytes,
    signer: Signer,
    detached: bool = True,
    timestamper: Callable[[bytes], bytes] | None = None,
    ltv_provider: Callable[[], list[cms.CMSAttribute]] | None = None,
    include_signing_time: bool = True,
) -> bytes:
    """Returns CMS SignedData DER with a single-signer CAdES signature.

    With ``detached=True`` the original content is not included in the result.
    Without ``timestamper`` the result is CAdES-BES. If given, it receives the signature value
    and returns the RFC 3161 token (ContentInfo DER), which is added as the
    unsigned attribute ``signatureTimeStampToken``: the result is CAdES-T.
    If ``ltv_provider`` is also given, it is called after the timestamp and returns
    the unsigned attributes with the chain and OCSP (CAdES-LT, see ``ltv.py``).
    ``include_signing_time=False`` omits ``signingTime``: PAdES carries the date
    declared in ``/M`` of the signature dictionary, not inside the CMS.
    """
    if ltv_provider is not None and timestamper is None:
        raise ValueError(t("la evidencia LTV exige un sello de tiempo previo (CAdES-T)"))
    certificate = signer.get_certificate()
    signer_info = _build_signer_info(
        content, signer, timestamper, ltv_provider, include_signing_time
    )

    encapsulated_content = {
        "content_type": "data",
        "content": None if detached else core.OctetString(content),
    }
    signed_data = cms.SignedData(
        {
            "version": "v1",
            "digest_algorithms": [{"algorithm": "sha256"}],
            "encap_content_info": encapsulated_content,
            "certificates": [cms.CertificateChoices(name="certificate", value=certificate)],
            "signer_infos": [signer_info],
        }
    )
    content_info = cms.ContentInfo(
        {"content_type": "signed_data", "content": signed_data}
    )
    # We use dump() without force=True to keep the DER bytes of the
    # certificate and of the TSA token intact and avoid recursive re-serializations.
    return content_info.dump()


def add_parallel_signature(
    proof_bytes: bytes,
    content: bytes,
    signer: Signer,
    timestamper: Callable[[bytes], bytes] | None = None,
    ltv_provider: Callable[[], list[cms.CMSAttribute]] | None = None,
) -> bytes:
    """Adds a second, parallel signature (another ``SignerInfo``) to an existing signature.

    Each signer signs the document on its own and carries its own timestamp; the
    previous signatures are kept byte for byte, so they still verify.
    """
    if ltv_provider is not None and timestamper is None:
        raise ValueError(t("la evidencia LTV exige un sello de tiempo previo (CAdES-T)"))
    content_info = cms.ContentInfo.load(proof_bytes)
    signed_data = content_info["content"]
    attached = signed_data["encap_content_info"]["content"].native
    if attached is not None and attached != content:
        raise ValueError(t("el documento indicado no coincide con el contenido adjunto en la firma"))

    certificate = signer.get_certificate()
    already_present = any(
        choice.name == "certificate" and choice.chosen.dump() == certificate.dump()
        for choice in signed_data["certificates"]
    )
    if already_present:
        raise ValueError(t("ese certificado ya ha firmado este archivo"))

    signer_info = _build_signer_info(content, signer, timestamper, ltv_provider)
    signed_data["signer_infos"].append(signer_info)
    signed_data["certificates"].append(
        cms.CertificateChoices(name="certificate", value=certificate)
    )
    return content_info.dump()
