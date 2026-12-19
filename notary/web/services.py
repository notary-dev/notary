"""Backend services for Notary's web interface."""

import contextlib
import io
import sys
import tempfile
from datetime import UTC
from pathlib import Path
from typing import Any

import PyKCS11
from asn1crypto import x509 as asn1_x509
from werkzeug.utils import secure_filename

from notary.i18n import t
from notary.info import (
    _to_bytes,
    _to_str,
    get_key_usage_names,
    identify_certificate_role,
)
from notary.pin_guard import (
    CARD_MAX_TRIES,
    MAX_FAILED_BEFORE_REFUSAL,
    PinGuard,
)
from notary.pkcs11_utils import find_pkcs11_module, get_token_flags_description
from notary.sign import run_sign
from notary.verify import verify_with_report


def safe_name(name: str | None, fallback: str) -> str:
    """Return a harmless file name for something a client uploaded (no directories, no ``..``)."""
    cleaned = secure_filename(Path((name or "").replace("\\", "/")).name)
    return cleaned or fallback


def ensure_test_certs() -> tuple[Path, Path, Path]:
    """Ensures the test certificates exist: in ``tools/test_certs`` of a checkout, else in ``~/.notary``."""
    root_dir = Path(__file__).resolve().parent.parent.parent
    if (root_dir / "tools").is_dir():
        certs_dir = root_dir / "tools" / "test_certs"
    else:  # installed as a package
        certs_dir = Path.home() / ".notary" / "test_certs"
    signer_key = certs_dir / "signer.key"
    signer_crt = certs_dir / "signer.crt"
    ca_crt = certs_dir / "test_ca.crt"

    stale = False
    if signer_crt.exists():
        # The cached signer certificate lasts 30 days: regenerate it once it has expired.
        from datetime import datetime

        from cryptography import x509

        cached = x509.load_pem_x509_certificate(signer_crt.read_bytes())
        stale = cached.not_valid_after_utc <= datetime.now(UTC)

    if stale or not (signer_key.exists() and signer_crt.exists() and ca_crt.exists()):
        certs_dir.mkdir(parents=True, exist_ok=True)
        from notary import testca as generate_test_ca

        now = generate_test_ca.datetime.now(UTC)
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


def _web_result(code: int, report: dict[str, Any], raw_output: str) -> dict[str, Any]:
    """Shape a ``verify_with_report`` report for the page; the verdict is the exit code's."""
    signers = []
    for signer in report["signers"]:
        entry = {key: ("" if value is None else value) for key, value in signer.items()}
        entry["status"] = signer["status"] or report["verdict"]
        entry["status_detail"] = signer["detail"] or ""
        entry.pop("detail", None)
        signers.append(entry)
    return {
        "verdict": report["verdict"],
        "verdict_message": report["message"] or report["verdict"],
        "exit_code": code,
        "signers": signers,
        "raw_output": raw_output.strip(),
    }


def verify_service(
    proof_bytes: bytes,
    proof_filename: str,
    content_bytes: bytes | None = None,
    content_filename: str | None = None,
    trust_files: list[tuple[str, bytes]] | None = None,
    at_time: str | None = None,
) -> dict[str, Any]:
    """Verifies a .csig signature file or a signed PDF."""
    with tempfile.TemporaryDirectory(prefix="notary-web-verify-") as tmpdir:
        tmppath = Path(tmpdir)
        proof_path = tmppath / ("proof_" + safe_name(proof_filename, "proof.csig"))
        proof_path.write_bytes(proof_bytes)

        content_path: Path | None = None
        if content_bytes is not None:
            content_path = tmppath / ("content_" + safe_name(content_filename, "original_content"))
            content_path.write_bytes(content_bytes)

        trust_paths: list[str] = []
        if trust_files:
            for number, (t_name, t_bytes) in enumerate(trust_files):
                t_path = tmppath / f"trust{number}_{safe_name(t_name, 'anchor.crt')}"
                t_path.write_bytes(t_bytes)
                trust_paths.append(str(t_path))

        # Redirect stdout and stderr
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        exit_code = 1
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            # ``run_verify`` already turns any unexpected failure into INVALID.
            exit_code, report = verify_with_report(
                str(proof_path),
                content=str(content_path) if content_path else None,
                trust=trust_paths if trust_paths else None,
                at=at_time if at_time else None,
            )

        combined_output = stdout_buf.getvalue()
        if stderr_buf.getvalue():
            combined_output += "\n" + stderr_buf.getvalue()

        return _web_result(exit_code, report, combined_output)


def sign_service(
    file_bytes: bytes,
    filename: str,
    fmt: str = "detached",
    use_test_certs: bool = False,
    key_bytes: bytes | None = None,
    cert_bytes: bytes | None = None,
    use_dnie: bool = False,
    pin: str | None = None,
    tsa_urls: list[str] | None = None,
    no_timestamp: bool = False,
    ltv: bool = False,
    chain_files: list[tuple[str, bytes]] | None = None,
    module_path: str | None = None,
) -> dict[str, Any]:
    """Signs a document and returns the resulting file and the log."""
    with tempfile.TemporaryDirectory(prefix="notary-web-sign-") as tmpdir:
        tmppath = Path(tmpdir)
        filename = safe_name(filename, "document")
        (tmppath / "doc").mkdir()  # apart from keys and chains, which share the folder above
        file_path = tmppath / "doc" / filename
        file_path.write_bytes(file_bytes)

        key_path_str: str | None = None
        cert_path_str: str | None = None
        chain_paths: list[str] = []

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

        # Determine the expected output file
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
    key_bytes: bytes | None = None,
    cert_bytes: bytes | None = None,
    use_dnie: bool = False,
    pin: str | None = None,
    tsa_urls: list[str] | None = None,
    no_timestamp: bool = False,
    ltv: bool = False,
    chain_files: list[tuple[str, bytes]] | None = None,
    module_path: str | None = None,
) -> dict[str, Any]:
    """Adds a co-signature to an existing proof."""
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

        key_path_str: str | None = None
        cert_path_str: str | None = None
        chain_paths: list[str] = []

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


def card_info_service(custom_module: str | None = None) -> dict[str, Any]:
    """Queries PKCS#11 readers, the DNIe card, certificates and the PIN security status."""
    result: dict[str, Any] = {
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

        # Inspect slots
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

                # Local PIN Guard
                guard = PinGuard()
                failures = guard.failed_attempts(serial)
                result["pin_guard"] = {
                    "failures": failures,
                    "max_allowed": MAX_FAILED_BEFORE_REFUSAL,
                    "card_max_tries": CARD_MAX_TRIES,
                    "refusal_active": failures >= MAX_FAILED_BEFORE_REFUSAL,
                }

                # Certificates on the card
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


def pin_guard_service(action: str, value: int | None = None) -> dict[str, Any]:
    """Manages the PIN Guard counter (query, reset or set its value)."""
    guard = PinGuard()
    info = card_info_service()

    token_k = None
    if info.get("token_info") and info["token_info"].get("serial"):
        token_k = info["token_info"]["serial"]

    if action == "reset":
        if token_k:
            guard.set_failed(token_k, 0)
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
            guard.set_failed(token_k, value)
        return {
            "success": True,
            "message": t("Contador fijado a {value} fallos.", value=value),
            "failures": value,
        }
    else:
        failures = guard.failed_attempts(token_k) if token_k else 0
        return {
            "success": True,
            "failures": failures,
            "max_allowed": MAX_FAILED_BEFORE_REFUSAL,
        }
