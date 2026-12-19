"""Servicios backend para la interfaz web de Notary."""

import contextlib
import io
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import PyKCS11
from asn1crypto import x509 as asn1_x509
from werkzeug.utils import secure_filename

from notary.i18n import t
from notary.info import (
    _to_bytes,
    _to_str,
    get_key_usage_names,
    identify_certificate_role,
    run_info,
)
from notary.pin_guard import (
    CARD_MAX_TRIES,
    MAX_FAILED_BEFORE_REFUSAL,
    PinGuard,
    run_pin_guard,
    token_key,
)
from notary.pkcs11_utils import find_pkcs11_module, get_token_flags_description
from notary.sign import run_sign
from notary.verify import run_verify


def safe_name(name: Optional[str], fallback: str) -> str:
    """Return a harmless file name for something a client uploaded (no directories, no ``..``)."""
    cleaned = secure_filename(Path((name or "").replace("\\", "/")).name)
    return cleaned or fallback


def ensure_test_certs() -> Tuple[Path, Path, Path]:
    """Asegura que los certificados de prueba existan en tools/test_certs."""
    root_dir = Path(__file__).resolve().parent.parent.parent
    certs_dir = root_dir / "tools" / "test_certs"
    signer_key = certs_dir / "signer.key"
    signer_crt = certs_dir / "signer.crt"
    ca_crt = certs_dir / "test_ca.crt"

    stale = False
    if signer_crt.exists():
        # The cached signer certificate lasts 30 days: regenerate it once it has expired.
        from datetime import datetime, timezone

        from cryptography import x509

        cached = x509.load_pem_x509_certificate(signer_crt.read_bytes())
        stale = cached.not_valid_after_utc <= datetime.now(timezone.utc)

    if stale or not (signer_key.exists() and signer_crt.exists() and ca_crt.exists()):
        certs_dir.mkdir(parents=True, exist_ok=True)
        from tools import generate_test_ca

        now = generate_test_ca.datetime.now(generate_test_ca.timezone.utc)
        ca_key = generate_test_ca.generate_private_key()
        ca_cert = generate_test_ca.create_ca_certificate(ca_key, now)
        generate_test_ca.save_certificate(ca_cert, ca_crt)

        s_key = generate_test_ca.generate_private_key()
        s_cert = generate_test_ca.create_signer_certificate(
            s_key,
            ca_cert,
            ca_key,
            now,
            common_name="Notary Test Signer",
            validity=generate_test_ca.timedelta(days=30),
        )
        generate_test_ca.save_private_key(s_key, signer_key)
        generate_test_ca.save_certificate(s_cert, signer_crt)

    return signer_key, signer_crt, ca_crt


# La salida de ``verify`` puede estar en inglés o en español (``notary.i18n``): se reconoce
# por su estructura (número de paso, palabra de veredicto) y no por los textos traducidos.
_VERDICT_LINE = re.compile(
    r"^(?P<final>VEREDICTO FINAL|FINAL VERDICT|VEREDICTO|VERDICT): "
    r"(?P<rest>(?P<verdict>VALID|INVALID|INDETERMINATE)\b.*)$"
)
_BLOCK_HEADER = re.compile(r"^=== .+ \d+ \S+ \d+ ===$", re.MULTILINE)
_STEP_LINE = re.compile(r"^\[(\d)\] .*?\.{3,} (.*)$")
_STEP_FIELDS = {
    "1": "format",
    "2": "digest",
    "3": "signer",
    "4": "math",
    "5": "chain",
    "6": "timestamp",
    "7": "validity",
    "8": "ocsp",
    "9": "signing_time",
}
_VERDICT_BY_EXIT_CODE = {0: "VALID", 1: "INVALID", 2: "INDETERMINATE"}


def _parse_verification_output(raw_output: str, exit_code: int) -> Dict[str, Any]:
    """Extrae estructura clara del resultado textual de verify.

    El veredicto global es siempre el del código de salida; el texto solo aporta el
    detalle. Así un texto inesperado nunca puede mostrar como VALID una firma que no lo es.
    """
    verdict = _VERDICT_BY_EXIT_CODE.get(exit_code, "INVALID")
    verdict_message = ""
    for line in raw_output.splitlines():
        match = _VERDICT_LINE.match(line.strip())
        if match is None:
            continue
        verdict_message = match.group("rest")
        if "FINAL" in match.group("final"):
            break

    # Dividir por firmantes si hay bloques
    parts = _BLOCK_HEADER.split(raw_output)
    if len(parts) > 1:
        signer_blocks = [part.strip() for part in parts[1:] if part.strip()]
    else:
        signer_blocks = [raw_output]
    # Un bloque sin línea de veredicto nunca se da por bueno.
    default_status = verdict if len(signer_blocks) == 1 else "INDETERMINATE"

    signers_info = []
    for idx, block in enumerate(signer_blocks):
        info: Dict[str, Any] = {
            "index": idx + 1,
            "format": "",
            "digest": "",
            "signer": "",
            "math": "",
            "chain": "",
            "timestamp": "",
            "validity": "",
            "ocsp": "",
            "signing_time": "",
            "status": default_status,
        }
        for line in block.splitlines():
            line_s = line.strip()
            step = _STEP_LINE.match(line_s)
            if step is not None:
                info[_STEP_FIELDS.get(step.group(1), "other")] = step.group(2).strip(" .")
                continue
            match = _VERDICT_LINE.match(line_s)
            if match is not None and "FINAL" not in match.group("final"):
                info["status"] = match.group("verdict")
                info["status_detail"] = match.group("rest")
        info.pop("other", None)
        signers_info.append(info)

    return {
        "verdict": verdict,
        "verdict_message": verdict_message or verdict,
        "exit_code": exit_code,
        "signers": signers_info,
        "raw_output": raw_output.strip(),
    }


def verify_service(
    proof_bytes: bytes,
    proof_filename: str,
    content_bytes: Optional[bytes] = None,
    content_filename: Optional[str] = None,
    trust_files: Optional[List[Tuple[str, bytes]]] = None,
    at_time: Optional[str] = None,
) -> Dict[str, Any]:
    """Verifica un archivo de firma .csig o PDF firmado."""
    with tempfile.TemporaryDirectory(prefix="notary-web-verify-") as tmpdir:
        tmppath = Path(tmpdir)
        proof_path = tmppath / ("proof_" + safe_name(proof_filename, "proof.csig"))
        proof_path.write_bytes(proof_bytes)

        content_path: Optional[Path] = None
        if content_bytes is not None:
            content_path = tmppath / ("content_" + safe_name(content_filename, "original_content"))
            content_path.write_bytes(content_bytes)

        trust_paths: List[str] = []
        if trust_files:
            for number, (t_name, t_bytes) in enumerate(trust_files):
                t_path = tmppath / f"trust{number}_{safe_name(t_name, 'anchor.crt')}"
                t_path.write_bytes(t_bytes)
                trust_paths.append(str(t_path))

        # Redirigir stdout y stderr
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        exit_code = 1
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            # ``run_verify`` ya convierte cualquier fallo inesperado en INVALID.
            exit_code = run_verify(
                str(proof_path),
                content=str(content_path) if content_path else None,
                trust=trust_paths if trust_paths else None,
                at=at_time if at_time else None,
            )

        combined_output = stdout_buf.getvalue()
        if stderr_buf.getvalue():
            combined_output += "\n" + stderr_buf.getvalue()

        return _parse_verification_output(combined_output, exit_code)


def sign_service(
    file_bytes: bytes,
    filename: str,
    fmt: str = "detached",
    use_test_certs: bool = False,
    key_bytes: Optional[bytes] = None,
    cert_bytes: Optional[bytes] = None,
    use_dnie: bool = False,
    pin: Optional[str] = None,
    tsa_urls: Optional[List[str]] = None,
    no_timestamp: bool = False,
    ltv: bool = False,
    chain_files: Optional[List[Tuple[str, bytes]]] = None,
    module_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Firma un documento y devuelve el archivo resultante y el registro."""
    with tempfile.TemporaryDirectory(prefix="notary-web-sign-") as tmpdir:
        tmppath = Path(tmpdir)
        filename = safe_name(filename, "document")
        (tmppath / "doc").mkdir()  # apart from keys and chains, which share the folder above
        file_path = tmppath / "doc" / filename
        file_path.write_bytes(file_bytes)

        key_path_str: Optional[str] = None
        cert_path_str: Optional[str] = None
        chain_paths: List[str] = []

        if use_test_certs:
            s_key, s_cert, ca_crt = ensure_test_certs()
            key_path_str = str(s_key)
            cert_path_str = str(s_cert)
            if ltv:
                chain_paths.append(str(ca_crt))
        elif key_bytes and cert_bytes:
            kp = tmppath / "signer.key"
            cp = tmppath / "signer.crt"
            kp.write_bytes(key_bytes)
            cp.write_bytes(cert_bytes)
            key_path_str = str(kp)
            cert_path_str = str(cp)

        if chain_files:
            for number, (c_name, c_bytes) in enumerate(chain_files):
                cp = tmppath / f"chain{number}_{safe_name(c_name, 'cert.crt')}"
                cp.write_bytes(c_bytes)
                chain_paths.append(str(cp))

        pin_provider = None
        if use_dnie and pin:
            pin_provider = lambda: pin

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        exit_code = 1

        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                exit_code = run_sign(
                    str(file_path),
                    fmt=fmt,
                    tsa_urls=tsa_urls,
                    key=key_path_str,
                    cert=cert_path_str,
                    no_timestamp=no_timestamp,
                    module=module_path,
                    ltv=ltv,
                    chain=chain_paths if chain_paths else None,
                    pin_provider=pin_provider,
                )
            except Exception as e:
                print(t("[!] Error inesperado en firma: {error}", error=e), file=sys.stderr)
                exit_code = 1

        log = stdout_buf.getvalue()
        if stderr_buf.getvalue():
            log += "\n" + stderr_buf.getvalue()

        # Determinar archivo de salida esperado
        if fmt == "pades":
            out_path = Path(str(file_path.with_suffix("")) + ".signed.pdf")
            out_filename = Path(filename).stem + ".signed.pdf"
            mime_type = "application/pdf"
        else:
            out_path = Path(str(file_path) + ".csig")
            out_filename = filename + ".csig"
            mime_type = "application/pkcs7-signature"

        if exit_code == 0 and out_path.exists():
            signed_bytes = out_path.read_bytes()
            return {
                "success": True,
                "filename": out_filename,
                "file_bytes": signed_bytes,
                "file_size": len(signed_bytes),
                "mime_type": mime_type,
                "log": log.strip(),
            }
        else:
            return {
                "success": False,
                "error": t("No se pudo generar la firma digital."),
                "log": log.strip(),
            }


def cosign_service(
    proof_bytes: bytes,
    proof_filename: str,
    file_bytes: bytes,
    filename: str,
    use_test_certs: bool = False,
    key_bytes: Optional[bytes] = None,
    cert_bytes: Optional[bytes] = None,
    use_dnie: bool = False,
    pin: Optional[str] = None,
    tsa_urls: Optional[List[str]] = None,
    no_timestamp: bool = False,
    ltv: bool = False,
    chain_files: Optional[List[Tuple[str, bytes]]] = None,
    module_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Añade una co-firma a una prueba existente."""
    with tempfile.TemporaryDirectory(prefix="notary-web-cosign-") as tmpdir:
        tmppath = Path(tmpdir)
        proof_filename = safe_name(proof_filename, "proof.csig")
        (tmppath / "proof").mkdir()
        proof_path = tmppath / "proof" / proof_filename
        proof_path.write_bytes(proof_bytes)

        filename = safe_name(filename, "document")
        (tmppath / "doc").mkdir()
        file_path = tmppath / "doc" / filename
        file_path.write_bytes(file_bytes)

        key_path_str: Optional[str] = None
        cert_path_str: Optional[str] = None
        chain_paths: List[str] = []

        if use_test_certs:
            s_key, s_cert, ca_crt = ensure_test_certs()
            key_path_str = str(s_key)
            cert_path_str = str(s_cert)
            if ltv:
                chain_paths.append(str(ca_crt))
        elif key_bytes and cert_bytes:
            kp = tmppath / "signer.key"
            cp = tmppath / "signer.crt"
            kp.write_bytes(key_bytes)
            cp.write_bytes(cert_bytes)
            key_path_str = str(kp)
            cert_path_str = str(cp)

        if chain_files:
            for number, (c_name, c_bytes) in enumerate(chain_files):
                cp = tmppath / f"chain{number}_{safe_name(c_name, 'cert.crt')}"
                cp.write_bytes(c_bytes)
                chain_paths.append(str(cp))

        pin_provider = None
        if use_dnie and pin:
            pin_provider = lambda: pin

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        exit_code = 1

        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                exit_code = run_sign(
                    str(file_path),
                    base_proof=str(proof_path),
                    tsa_urls=tsa_urls,
                    key=key_path_str,
                    cert=cert_path_str,
                    no_timestamp=no_timestamp,
                    module=module_path,
                    ltv=ltv,
                    chain=chain_paths if chain_paths else None,
                    pin_provider=pin_provider,
                )
            except Exception as e:
                print(t("[!] Error inesperado en co-firma: {error}", error=e), file=sys.stderr)
                exit_code = 1

        log = stdout_buf.getvalue()
        if stderr_buf.getvalue():
            log += "\n" + stderr_buf.getvalue()

        default_out = (
            str(proof_path)[:-5] + ".multi.csig"
            if str(proof_path).endswith(".csig")
            else str(proof_path) + ".multi.csig"
        )
        out_path = Path(default_out)
        out_filename = (
            proof_filename[:-5] + ".multi.csig"
            if proof_filename.endswith(".csig")
            else proof_filename + ".multi.csig"
        )

        if exit_code == 0 and out_path.exists():
            multi_bytes = out_path.read_bytes()
            return {
                "success": True,
                "filename": out_filename,
                "file_bytes": multi_bytes,
                "file_size": len(multi_bytes),
                "mime_type": "application/pkcs7-signature",
                "log": log.strip(),
            }
        else:
            return {
                "success": False,
                "error": t("No se pudo generar la co-firma."),
                "log": log.strip(),
            }


def card_info_service(custom_module: Optional[str] = None) -> Dict[str, Any]:
    """Consulta lectores PKCS#11, tarjeta DNIe, certificados y estado de seguridad del PIN."""
    result: Dict[str, Any] = {
        "success": False,
        "module_path": None,
        "readers_count": 0,
        "token_present": False,
        "token_info": None,
        "pin_flags": [],
        "pin_guard": None,
        "certificates": [],
        "log": "",
    }

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        try:
            module_path = find_pkcs11_module(custom_module)
            result["module_path"] = module_path
        except FileNotFoundError as e:
            result["log"] = t("Módulo PKCS#11 no encontrado: {error}", error=e)
            return result

        p11 = PyKCS11.PyKCS11Lib()
        try:
            p11.load(module_path)
        except Exception as e:
            result["log"] = t(
                "No se pudo cargar la biblioteca PKCS#11 ({path}): {error}", path=module_path, error=e
            )
            return result

        try:
            all_slots = p11.getSlotList()
            result["readers_count"] = len(all_slots)
        except Exception as e:
            result["log"] = t("No se pudo consultar las ranuras PKCS#11: {error}", error=e)
            return result

        if not all_slots:
            result["log"] = t("No se han detectado lectores de tarjetas PKCS#11 conectados.")
            return result

        # Inspeccionar ranuras
        for slot in all_slots:
            try:
                slot_info = p11.getSlotInfo(slot)
                token_present = bool(slot_info.flags & PyKCS11.CKF_TOKEN_PRESENT)
                if not token_present:
                    continue

                result["token_present"] = True
                token_info = p11.getTokenInfo(slot)
                serial = token_info.serialNumber.strip()

                result["token_info"] = {
                    "label": token_info.label.strip(),
                    "manufacturer": token_info.manufacturerID.strip(),
                    "model": token_info.model.strip(),
                    "serial": serial,
                }

                # PIN Flags
                flags = get_token_flags_description(token_info.flags)
                pin_flags_list = []
                for name, is_set in flags:
                    pin_flags_list.append({"name": name, "active": bool(is_set)})
                result["pin_flags"] = pin_flags_list

                # PIN Guard local
                guard = PinGuard()
                t_key = token_key(serial)
                failures = guard.get_failures(t_key)
                result["pin_guard"] = {
                    "failures": failures,
                    "max_allowed": MAX_FAILED_BEFORE_REFUSAL,
                    "card_max_tries": CARD_MAX_TRIES,
                    "refusal_active": failures >= MAX_FAILED_BEFORE_REFUSAL,
                }

                # Certificados en la tarjeta
                try:
                    session = p11.openSession(slot)
                    cert_objs = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE)])
                    certs_list = []
                    for c_obj in cert_objs:
                        attrs = session.getAttributeValue(
                            c_obj,
                            [
                                PyKCS11.CKA_VALUE,
                                PyKCS11.CKA_LABEL,
                                PyKCS11.CKA_ID,
                            ],
                        )
                        c_val = _to_bytes(attrs[0])
                        c_label = _to_str(attrs[1])
                        cert = asn1_x509.Certificate.load(c_val)
                        role = identify_certificate_role(cert, c_label)
                        usages = sorted(list(get_key_usage_names(cert)))

                        certs_list.append(
                            {
                                "role": role,
                                "label": c_label,
                                "subject": cert.subject.human_friendly,
                                "issuer": cert.issuer.human_friendly,
                                "not_before": cert.not_valid_before.strftime("%Y-%m-%d %H:%M:%S UTC"),
                                "not_after": cert.not_valid_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
                                "key_usages": usages,
                                "serial": hex(cert.serial_number),
                            }
                        )
                    result["certificates"] = certs_list
                except Exception as e_sess:
                    result["log"] += "\n" + t("Error leyendo certificados: {error}", error=e_sess)

                result["success"] = True
                break
            except Exception as e_slot:
                result["log"] += "\n" + t("Error inspeccionando ranura: {error}", error=e_slot)

    result["log"] += stdout_buf.getvalue()
    if stderr_buf.getvalue():
        result["log"] += "\n" + stderr_buf.getvalue()

    return result


def pin_guard_service(action: str, value: Optional[int] = None) -> Dict[str, Any]:
    """Gestiona el contador de PIN Guard (consultar, reiniciar o fijar valor)."""
    guard = PinGuard()
    info = card_info_service()

    token_k = None
    if info.get("token_info") and info["token_info"].get("serial"):
        token_k = token_key(info["token_info"]["serial"])

    if action == "reset":
        if token_k:
            guard.reset(token_k)
        return {
            "success": True,
            "message": t("Contador de fallos de PIN reiniciado a 0."),
            "failures": 0,
        }
    elif action == "set" and value is not None:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= CARD_MAX_TRIES:
            return {
                "success": False,
                "error": t("--set debe estar entre 0 y {maximum}.", maximum=CARD_MAX_TRIES),
            }
        if token_k:
            guard.set_failures(token_k, value)
        return {
            "success": True,
            "message": t("Contador fijado a {value} fallos.", value=value),
            "failures": value,
        }
    else:
        failures = guard.get_failures(token_k) if token_k else 0
        return {
            "success": True,
            "failures": failures,
            "max_allowed": MAX_FAILED_BEFORE_REFUSAL,
        }
