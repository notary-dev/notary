"""Servicios backend para la interfaz web de Notary."""

import contextlib
import io
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import PyKCS11
from asn1crypto import x509 as asn1_x509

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
from notary.verify import _run_verify


def ensure_test_certs() -> Tuple[Path, Path, Path]:
    """Asegura que los certificados de prueba existan en tools/test_certs."""
    root_dir = Path(__file__).resolve().parent.parent.parent
    certs_dir = root_dir / "tools" / "test_certs"
    signer_key = certs_dir / "signer.key"
    signer_crt = certs_dir / "signer.crt"
    ca_crt = certs_dir / "test_ca.crt"

    if not (signer_key.exists() and signer_crt.exists() and ca_crt.exists()):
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
            validity_days=30,
        )
        generate_test_ca.save_private_key(s_key, signer_key)
        generate_test_ca.save_certificate(s_cert, signer_crt)

    return signer_key, signer_crt, ca_crt


def _parse_verification_output(raw_output: str, exit_code: int) -> Dict[str, Any]:
    """Extrae estructura clara del resultado textual de verify."""
    verdict = "VALID" if exit_code == 0 else ("INVALID" if exit_code == 1 else "INDETERMINATE")
    verdict_message = ""

    for line in raw_output.splitlines():
        if "VEREDICTO FINAL:" in line:
            verdict_message = line.replace("VEREDICTO FINAL:", "").strip()
            if "VALID" in line:
                verdict = "VALID"
            elif "INVALID" in line:
                verdict = "INVALID"
            elif "INDETERMINATE" in line:
                verdict = "INDETERMINATE"
            break
        elif "VEREDICTO:" in line:
            verdict_message = line.replace("VEREDICTO:", "").strip()
            if "VALID" in line:
                verdict = "VALID"
            elif "INVALID" in line:
                verdict = "INVALID"
            elif "INDETERMINATE" in line:
                verdict = "INDETERMINATE"

    # Dividir por firmantes si hay bloques
    signer_blocks = []
    if "=== Firmante" in raw_output or "=== Firma PDF" in raw_output:
        raw_blocks = re.split(r"===\s+(?:Firmante|Firma PDF)\s+\d+\s+de\s+\d+\s+===", raw_output)
        for b in raw_blocks[1:]:
            if b.strip():
                signer_blocks.append(b.strip())
    else:
        signer_blocks.append(raw_output)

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
            "status": "VALID",
        }
        for line in block.splitlines():
            line_s = line.strip()
            if line_s.startswith("[1] Formato"):
                info["format"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("[2] Resumen"):
                info["digest"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("[3] Firmante"):
                info["signer"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("[4] Firma matemática"):
                info["math"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("[5] Cadena"):
                info["chain"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("[6] Sello de tiempo"):
                info["timestamp"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("[7] Validez temporal"):
                info["validity"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("[8] Estado de revocación"):
                info["ocsp"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("[9] signingTime"):
                info["signing_time"] = line.split("...", 1)[-1].strip(" .")
            elif line_s.startswith("VEREDICTO:"):
                v_line = line_s.replace("VEREDICTO:", "").strip()
                if "VALID" in v_line:
                    info["status"] = "VALID"
                elif "INVALID" in v_line:
                    info["status"] = "INVALID"
                elif "INDETERMINATE" in v_line:
                    info["status"] = "INDETERMINATE"
                info["status_detail"] = v_line

        signers_info.append(info)

    return {
        "verdict": verdict,
        "verdict_message": verdict_message or f"Veredicto {verdict}",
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
        proof_path = tmppath / proof_filename
        proof_path.write_bytes(proof_bytes)

        content_path: Optional[Path] = None
        if content_bytes is not None:
            c_name = content_filename or "original_content"
            content_path = tmppath / c_name
            content_path.write_bytes(content_bytes)

        trust_paths: List[str] = []
        if trust_files:
            for t_name, t_bytes in trust_files:
                t_path = tmppath / t_name
                t_path.write_bytes(t_bytes)
                trust_paths.append(str(t_path))

        # Redirigir stdout y stderr
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        exit_code = 1
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                exit_code = _run_verify(
                    str(proof_path),
                    content=str(content_path) if content_path else None,
                    trust=trust_paths if trust_paths else None,
                    at=at_time if at_time else None,
                )
            except Exception as e:
                print(f"VEREDICTO: INVALID — {e}")
                exit_code = 1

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
        file_path = tmppath / filename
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
            for c_name, c_bytes in chain_files:
                cp = tmppath / f"chain_{c_name}"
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
                print(f"[!] Error inesperado en firma: {e}", file=io.sys.stderr)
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
                "error": "No se pudo generar la firma digital.",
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
        proof_path = tmppath / proof_filename
        proof_path.write_bytes(proof_bytes)

        file_path = tmppath / filename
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
            for c_name, c_bytes in chain_files:
                cp = tmppath / f"chain_{c_name}"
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
                print(f"[!] Error inesperado en co-firma: {e}", file=io.sys.stderr)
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
                "error": "No se pudo generar la co-firma.",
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
            result["log"] = f"Módulo PKCS#11 no encontrado: {e}"
            return result

        p11 = PyKCS11.PyKCS11Lib()
        try:
            p11.load(module_path)
        except Exception as e:
            result["log"] = f"No se pudo cargar la biblioteca PKCS#11 ({module_path}): {e}"
            return result

        try:
            all_slots = p11.getSlotList()
            result["readers_count"] = len(all_slots)
        except Exception as e:
            result["log"] = f"No se pudo consultar las ranuras PKCS#11: {e}"
            return result

        if not all_slots:
            result["log"] = "No se han detectado lectores de tarjetas PKCS#11 conectados."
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
                    result["log"] += f"\nError leyendo certificados: {e_sess}"

                result["success"] = True
                break
            except Exception as e_slot:
                result["log"] += f"\nError inspeccionando ranura: {e_slot}"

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
            "message": "Contador de fallos de PIN reiniciado a 0.",
            "failures": 0,
        }
    elif action == "set" and value is not None:
        if token_k:
            guard.set_failures(token_k, value)
        return {
            "success": True,
            "message": f"Contador fijado a {value} fallos.",
            "failures": value,
        }
    else:
        failures = guard.get_failures(token_k) if token_k else 0
        return {
            "success": True,
            "failures": failures,
            "max_allowed": MAX_FAILED_BEFORE_REFUSAL,
        }
