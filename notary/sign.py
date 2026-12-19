"""``sign`` command: signs a file with CAdES and, unless --no-timestamp, timestamps it."""

import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import PyKCS11
from asn1crypto import pem
from asn1crypto import x509 as asn1_x509
from cryptography.exceptions import InvalidSignature
from pypdf.errors import PyPdfError

from notary.cades.builder import add_parallel_signature, build_cades_bes
from notary.evidence import collect_ltv_attributes
from notary.i18n import t
from notary.pades import sign_pdf
from notary.signer.pkcs11_signer import PKCS11Signer
from notary.signer.software_signer import SoftwareSigner
from notary.tsa import DEFAULT_TSA_URLS, TimestampError, request_timestamp


def load_certificates(paths: list[str] | None) -> list[asn1_x509.Certificate]:
    """Loads PEM or DER certificates given with --chain."""
    certificates: list[asn1_x509.Certificate] = []
    for path in paths or []:
        raw = Path(path).read_bytes()
        if pem.detect(raw):
            for _, _, der in pem.unarmor(raw, multiple=True):
                certificates.append(asn1_x509.Certificate.load(der))
        else:
            certificates.append(asn1_x509.Certificate.load(raw))
    return certificates


def run_sign(
    file: str,
    fmt: str = "detached",
    tsa_urls: list[str] | None = None,
    out: str | None = None,
    key: str | None = None,
    cert: str | None = None,
    no_timestamp: bool = False,
    module: str | None = None,
    ltv: bool = False,
    chain: list[str] | None = None,
    base_proof: str | None = None,
    pin_provider: Callable[[], str] | None = None,
) -> int:
    """Signs ``file``. Returns 0 if the proof was written and non-zero otherwise."""
    if no_timestamp and tsa_urls:
        print(t("[!] --no-timestamp y --tsa son incompatibles."), file=sys.stderr)
        return 2
    if bool(key) != bool(cert):
        print(t("[!] --key y --cert deben indicarse juntos."), file=sys.stderr)
        return 2
    if fmt == "pades" and (ltv or base_proof):
        print(
            t(
                "[!] --format pades no admite --ltv ni cosign: para añadir otro firmante, "
                "firma de nuevo el PDF ya firmado."
            ),
            file=sys.stderr,
        )
        return 2
    if ltv and no_timestamp:
        print(t("[!] --ltv exige sello de tiempo: es incompatible con --no-timestamp."), file=sys.stderr)
        return 2
    if chain and not ltv:
        print(t("[!] --chain solo tiene sentido junto con --ltv."), file=sys.stderr)
        return 2
    if key and module:
        print(
            t("[!] --module solo aplica a la firma con DNIe y no puede combinarse con --key/--cert."),
            file=sys.stderr,
        )
        return 2

    if base_proof:
        default_out = base_proof[:-5] + ".multi.csig" if base_proof.endswith(".csig") else base_proof + ".multi.csig"
        out_path = Path(out) if out else Path(default_out)
    elif fmt == "pades":
        out_path = Path(out) if out else Path(str(Path(file).with_suffix("")) + ".signed.pdf")
    else:
        out_path = Path(out) if out else Path(file + ".csig")
    detached = fmt in ("detached", "pades")

    try:
        content = Path(file).read_bytes()
        extra_certs = load_certificates(chain)
        base_bytes = Path(base_proof).read_bytes() if base_proof else None
        signer: Any
        if key and cert:
            signer = SoftwareSigner(key, cert)
        else:
            kwargs: dict[str, Any] = {}
            if pin_provider is not None:
                kwargs["pin_provider"] = pin_provider
            signer = PKCS11Signer(module_path=module, **kwargs)
    except (OSError, ValueError, TypeError, RuntimeError, PyKCS11.PyKCS11Error) as error:
        print(t("[!] No se puede preparar la firma: {error}", error=error), file=sys.stderr)
        return 1

    print(t("[1] Documento ..................... {file} ({size} bytes)", file=file, size=len(content)))
    print(
        t(
            "[2] Formato ....................... {format}",
            format="PAdES" if fmt == "pades" else "CAdES " + fmt,
        )
    )
    print(
        t(
            "[3] Firmante ...................... {subject}",
            subject=signer.get_certificate().subject.human_friendly,
        )
    )

    timestamper = None
    if no_timestamp:
        print(t("[4] Sello de tiempo ............... OMITIDO (--no-timestamp)"))
    else:
        urls = tsa_urls or DEFAULT_TSA_URLS
        print(t("[4] Sello de tiempo ............... solicitando a la TSA"))

        def timestamper(signature: bytes) -> bytes:
            token, url = request_timestamp(signature, urls)
            print(t("      sellado por {url}", url=url))
            return token

    step = 5
    ltv_provider = None
    if ltv:
        print(
            t(
                "[{step}] Evidencia LTV ................. cadena y OCSP del firmante tras el sello",
                step=step,
            )
        )
        step += 1

        def ltv_provider():
            return collect_ltv_attributes(signer.get_certificate(), extra_certs)

    try:
        if fmt == "pades":
            def build_cms(signed_bytes: bytes) -> bytes:
                return build_cades_bes(
                    signed_bytes,
                    signer,
                    detached=True,
                    timestamper=timestamper,
                    include_signing_time=False,
                )

            proof = sign_pdf(content, build_cms)
        elif base_bytes is not None:
            proof = add_parallel_signature(
                base_bytes, content, signer, timestamper=timestamper, ltv_provider=ltv_provider
            )
        else:
            proof = build_cades_bes(
                content, signer, detached=detached, timestamper=timestamper, ltv_provider=ltv_provider
            )
    except TimestampError as error:
        print(t("[!] No se ha podido obtener el sello de tiempo: {error}", error=error), file=sys.stderr)
        print(t("[!] No se escribe ninguna firma sin sello."), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n" + t("[!] Interrumpido por el usuario. No se escribe ninguna firma."), file=sys.stderr)
        return 130
    except (RuntimeError, ValueError, PyKCS11.PyKCS11Error, InvalidSignature, PyPdfError) as error:
        print(t("[!] Error durante la firma: {error}", error=repr(error)), file=sys.stderr)
        return 1

    try:
        out_path.write_bytes(proof)
    except OSError as error:
        print(t("[!] No se puede escribir {path}: {error}", path=out_path, error=error), file=sys.stderr)
        return 1
    if no_timestamp:
        result = (
            t("PAdES-B-B (sin sello de tiempo)")
            if fmt == "pades"
            else t("CAdES-BES (sin sello de tiempo)")
        )
        print(t("[{step}] Resultado ..................... {result}", step=step, result=result))
        declared = t("la fecha /M del PDF") if fmt == "pades" else "signingTime"
        print(
            t(
                "[!] AVISO: la única hora de este fichero es {declared}, una "
                "declaración del firmante. No es una prueba de cuándo se firmó.",
                declared=declared,
            )
        )
    else:
        level = t("CAdES-LT (sello + evidencia incrustada)") if ltv else "CAdES-T"
        if fmt == "pades":
            level = t("PAdES-B-T (CAdES-T dentro del PDF)")
        print(t("[{step}] Resultado ..................... {result}", step=step, result=level))
    print(t("[{step}] Escrito ....................... {path}", step=step + 1, path=out_path))
    return 0
