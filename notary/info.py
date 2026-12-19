"""Implementation of the 'notary info' command."""

import sys
from typing import Optional, Set
import PyKCS11
from asn1crypto import x509

from notary.i18n import t
from notary.pkcs11_utils import find_pkcs11_module, get_token_flags_description


def get_key_usage_names(cert: x509.Certificate) -> Set[str]:
    """Extract set of key usage strings from certificate if present."""
    try:
        ku_ext = cert.key_usage_value
        if ku_ext and ku_ext.native:
            return set(ku_ext.native)
    except Exception:
        pass
    return set()


def identify_certificate_role(cert: x509.Certificate, label: str) -> str:
    """Identify whether a certificate is for digital signature or authentication.
    
    Uses the KeyUsage bits documented for DNIe certificates, with the token label
    as a fallback when the extension does not identify the role:
    - Non-repudiation (content_commitment) -> CertFirmaDigital
    - Digital signature -> CertAutenticacion
    """
    usages = get_key_usage_names(cert)
    
    if "non_repudiation" in usages or "content_commitment" in usages:
        return t("CERTIFICADO DE FIRMA DIGITAL (CertFirmaDigital)")
    elif "digital_signature" in usages:
        return t("CERTIFICADO DE AUTENTICACIÓN (CertAutenticacion)")
    
    # Fallback to label if KeyUsage is absent or ambiguous
    if "firma" in label.lower():
        return t("FIRMA DIGITAL (según etiqueta)")
    if "autentica" in label.lower():
        return t("AUTENTICACIÓN (según etiqueta)")
    
    return t("CERTIFICADO X.509")


def _to_bytes(val) -> bytes:
    """Safely convert PyKCS11 attribute value to bytes."""
    if isinstance(val, bytes):
        return val
    if isinstance(val, (list, tuple)):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("latin1", errors="replace")
    return bytes(val)


def _to_str(val) -> str:
    """Safely convert PyKCS11 attribute value to a human readable string."""
    if isinstance(val, str):
        return val
    if isinstance(val, (bytes, bytearray)):
        return val.decode("utf-8", errors="replace")
    if isinstance(val, (list, tuple)):
        try:
            return bytes(val).decode("utf-8", errors="replace")
        except Exception:
            return "".join(chr(b) if isinstance(b, int) else str(b) for b in val)
    return str(val)


def run_info(custom_module: Optional[str] = None) -> int:
    """Execute the 'notary info' command."""
    print("=" * 70)
    print(t(" NOTARY INFO — Información de lectores y certificados PKCS#11"))
    print("=" * 70)

    try:
        module_path = find_pkcs11_module(custom_module)
        print(t("[+] Se ha cargado el módulo PKCS#11: {path}", path=module_path))
    except FileNotFoundError as e:
        print(t("[-] Error: {error}", error=e), file=sys.stderr)
        return 1

    p11 = PyKCS11.PyKCS11Lib()
    try:
        p11.load(module_path)
    except Exception as e:
        print(
            t(
                "[-] No se ha podido cargar la biblioteca PKCS#11 ({path}): {error}",
                path=module_path,
                error=e,
            ),
            file=sys.stderr,
        )
        return 1

    try:
        all_slots = p11.getSlotList()
    except Exception as e:
        print(
            t("[-] No se ha podido consultar la lista de ranuras PKCS#11: {error}", error=e),
            file=sys.stderr,
        )
        return 1

    if not all_slots:
        print(
            t(
                "[-] No se han encontrado ranuras PKCS#11 disponibles. Comprueba que el lector está "
                "conectado o, con el móvil, que DNIe Remote está abierto y vinculado."
            )
        )
        return 1

    print(t("[+] Ranuras PKCS#11 detectadas: {count}", count=len(all_slots)))

    token_found = False
    inspection_failed = False
    for slot_idx, slot in enumerate(all_slots):
        try:
            slot_info = p11.getSlotInfo(slot)
            token_present = bool(slot_info.flags & PyKCS11.CKF_TOKEN_PRESENT)
            print("\n" + t("--- Ranura {index} (ID: 0x{slot_id}) ---", index=slot_idx, slot_id=f"{slot:X}"))
            print(t("  Descripción del lector: {value}", value=slot_info.slotDescription.strip()))
            print(t("  Fabricante         : {value}", value=slot_info.manufacturerID.strip()))
            print(t("  Tarjeta insertada  : {value}", value=t("SÍ") if token_present else t("NO")))

            if not token_present:
                continue

            token_found = True
            token_info = p11.getTokenInfo(slot)
            print(t("  Etiqueta del token : {value}", value=token_info.label.strip()))
            print(t("  Fabricante del token: {value}", value=token_info.manufacturerID.strip()))
            print(t("  Modelo del token   : {value}", value=token_info.model.strip()))
            print(t("  Número de serie    : {value}", value=token_info.serialNumber.strip()))

            # Show PIN security flags
            print("\n" + t("  [Estado de seguridad del PIN (flags PKCS#11)]:"))
            flags = get_token_flags_description(token_info.flags)
            for flag_name, is_set in flags:
                flag_str = t("ACTIVO") if is_set else t("inactivo")
                if flag_name == "USER_PIN_FINAL_TRY" and is_set:
                    print(
                        t(
                            "    [!] {flag}: ¡Atención! Solo queda un intento antes de que se bloquee el PIN.",
                            flag=flag_name,
                        )
                    )
                elif flag_name == "USER_PIN_LOCKED" and is_set:
                    print(
                        t(
                            "    [X] {flag}: El PIN está bloqueado. Acude a un Punto de Actualización "
                            "del DNIe para desbloquearlo.",
                            flag=flag_name,
                        )
                    )
                else:
                    print(f"    •  {flag_name:<30}: {flag_str}")

            # Open a public session WITHOUT login to read public certificates
            try:
                session = p11.openSession(slot)
            except PyKCS11.PyKCS11Error as e_sess:
                inspection_failed = True
                print("\n" + t("  [-] No se ha podido abrir una sesión con la tarjeta: {error}", error=e_sess))
                print(
                    t(
                        "      Si usas el móvil como lector, comprueba que la aplicación esté activa "
                        "y que el DNIe esté junto a la antena NFC."
                    )
                )
                continue

            try:
                cert_objects = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE)])
                print("\n" + t("  [Certificados en la tarjeta: {count}]", count=len(cert_objects)))

                if not cert_objects:
                    inspection_failed = True
                    print(t("    (No se han encontrado certificados X.509.)"))

                for c_idx, c_obj in enumerate(cert_objects, 1):
                    try:
                        attrs = session.getAttributeValue(c_obj, [
                            PyKCS11.CKA_VALUE,
                            PyKCS11.CKA_LABEL,
                            PyKCS11.CKA_ID
                        ])
                        cert_der = _to_bytes(attrs[0])
                        label = _to_str(attrs[1]).strip() if attrs[1] else t("(Certificado #{index})", index=c_idx)
                        cert = x509.Certificate.load(cert_der)

                        role = identify_certificate_role(cert, label)
                        usages = get_key_usage_names(cert)

                        validity = cert["tbs_certificate"]["validity"]
                        print("\n" + t("    Certificado #{index}: {label}", index=c_idx, label=label))
                        print("    --------------------------------------------------")
                        print(t("    Función / Rol      : {value}", value=role))
                        print(t("    Titular            : {value}", value=cert.subject.human_friendly))
                        print(t("    Emisor             : {value}", value=cert.issuer.human_friendly))
                        print(t("    Número de Serie    : {value}", value=f"0x{cert.serial_number:X}"))
                        print(t("    Válido desde (UTC) : {value}", value=validity["not_before"].native))
                        print(t("    Válido hasta (UTC) : {value}", value=validity["not_after"].native))
                        print(
                            t(
                                "    Uso de clave       : {value}",
                                value=", ".join(sorted(usages)) if usages else t("No especificado"),
                            )
                        )

                    except Exception as e_cert:
                        inspection_failed = True
                        print(
                            t(
                                "    [-] No se ha podido leer el certificado #{index}: {error}",
                                index=c_idx,
                                error=e_cert,
                            )
                        )

            finally:
                session.closeSession()

        except Exception as e_slot:
            inspection_failed = True
            print(t("  [-] No se ha podido inspeccionar la ranura {slot}: {error}", slot=slot, error=e_slot))

    if not token_found:
        print("\n" + t("[!] No se ha detectado ningún DNIe conectado."))
        print(t("    Conecta el lector USB o inicia y empareja DNIe Remote con el móvil."))
        inspection_failed = True

    if inspection_failed:
        print(t("[!] El diagnóstico no se ha podido completar correctamente."))

    print("\n" + "=" * 70)
    if inspection_failed:
        return 1
    return 0

