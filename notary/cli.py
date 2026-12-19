"""Command Line Interface (CLI) entry point for notary."""

import argparse
import contextlib
import sys
from typing import List, Optional

from notary import i18n
from notary.i18n import t


def _language_from_argv(argv: List[str]) -> Optional[str]:
    """Find ``--lang`` before parsing: the help texts are built in that language."""
    for index, arg in enumerate(argv):
        if arg == "--":
            break
        if arg == "--lang" and index + 1 < len(argv):
            return argv[index + 1]
        if arg.startswith("--lang="):
            return arg.split("=", 1)[1]
    return None


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser, with its help in the current language."""
    lang_help = t(
        "Idioma de los mensajes: en (inglés, por defecto) o es (español). "
        "También se puede fijar con la variable de entorno NOTARY_LANG."
    )
    # ``--lang`` is accepted before or after the command.
    lang_parent = argparse.ArgumentParser(add_help=False)
    lang_parent.add_argument(
        "--lang", choices=i18n.SUPPORTED_LANGUAGES, default=argparse.SUPPRESS, help=lang_help
    )

    parser = argparse.ArgumentParser(
        prog="notary",
        description=t(
            "Notary — Herramienta de firma electrónica CAdES-T con DNIe y sellos de tiempo RFC 3161."
        ),
    )
    parser.add_argument("--lang", choices=i18n.SUPPORTED_LANGUAGES, default=None, help=lang_help)

    subparsers = parser.add_subparsers(dest="command", help=t("Comandos disponibles:"))

    def add_command(name: str, help_text: str) -> argparse.ArgumentParser:
        return subparsers.add_parser(name, help=help_text, parents=[lang_parent])

    # Command: info
    parser_info = add_command(
        "info",
        t("Muestra los lectores, el DNIe, sus certificados y el estado del PIN."),
    )
    parser_info.add_argument(
        "--module",
        metavar=t("RUTA"),
        default=None,
        help=t("Ruta al módulo PKCS#11 (.dll o .so). Si se omite, se intenta detectar automáticamente."),
    )

    # Command: sign
    parser_sign = add_command(
        "sign",
        t("Firma un archivo y añade un sello de tiempo RFC 3161."),
    )
    parser_sign.add_argument("file", help=t("Ruta al archivo a firmar."))
    parser_sign.add_argument(
        "--format",
        choices=["detached", "attached", "pades"],
        default="detached",
        help=t(
            "Formato: detached (separada), attached (con el contenido incluido) o pades "
            "(firma dentro de un PDF). Por defecto: detached."
        ),
    )
    parser_sign.add_argument(
        "--tsa",
        nargs="+",
        metavar="URL",
        default=None,
        help=t("Direcciones de autoridades de sellado de tiempo RFC 3161, en orden de preferencia."),
    )
    parser_sign.add_argument(
        "--out",
        metavar=t("ARCHIVO"),
        default=None,
        help=t("Ruta del archivo de firma .csig. Por defecto: <archivo>.csig."),
    )
    parser_sign.add_argument(
        "--key",
        metavar=t("CLAVE_PEM"),
        default=None,
        help=t("Ruta de la clave privada PEM para usar el firmante software de desarrollo."),
    )
    parser_sign.add_argument(
        "--cert",
        metavar="CERT_PEM",
        default=None,
        help=t("Ruta del certificado X.509 PEM asociado a la clave privada."),
    )
    parser_sign.add_argument(
        "--no-timestamp",
        action="store_true",
        help=t(
            "Solo desarrollo: firma sin sello de tiempo (CAdES-BES). "
            "No sirve como prueba de cuándo se firmó."
        ),
    )
    parser_sign.add_argument(
        "--module",
        metavar=t("RUTA"),
        default=None,
        help=t(
            "Ruta al módulo PKCS#11 para firmar con el DNIe. "
            "Si se omite, se intenta detectar automáticamente."
        ),
    )
    parser_sign.add_argument(
        "--ltv",
        action="store_true",
        help=t(
            "Incrusta en la firma la cadena de certificados y una respuesta OCSP (CAdES-LT) "
            "para verificarla años después y sin red."
        ),
    )
    parser_sign.add_argument(
        "--chain",
        nargs="+",
        metavar=t("CERTIFICADO"),
        default=None,
        help=t(
            "Certificados emisores (PEM o DER) para --ltv. "
            "Los que falten se descargan de la AIA del certificado."
        ),
    )

    # Command: pin-guard
    parser_guard = add_command(
        "pin-guard",
        t("Muestra, fija o reinicia el contador local de PIN incorrectos del DNIe (no pide el PIN)."),
    )
    parser_guard.add_argument(
        "--reset",
        action="store_true",
        help=t("Reinicia el contador a 0 (tras un PIN correcto fuera de notary o tras pasar por un PAD)."),
    )
    parser_guard.add_argument(
        "--set",
        type=int,
        default=None,
        metavar="N",
        dest="set_failed",
        help=t("Fija el contador a N fallos (0-3), si sabes cuántos se han gastado."),
    )
    parser_guard.add_argument(
        "--module", metavar=t("RUTA"), default=None, help=t("Ruta al módulo PKCS#11.")
    )

    # Command: cosign
    parser_cosign = add_command(
        "cosign",
        t("Añade una segunda firma en paralelo (otro firmante) a un .csig existente."),
    )
    parser_cosign.add_argument("proof", help=t("Ruta del .csig al que se añade la firma."))
    parser_cosign.add_argument(
        "file", help=t("Documento firmado (el mismo que en la primera firma).")
    )
    parser_cosign.add_argument(
        "--tsa", nargs="+", metavar="URL", default=None, help=t("TSA, en orden de preferencia.")
    )
    parser_cosign.add_argument(
        "--out",
        metavar=t("ARCHIVO"),
        default=None,
        help=t("Salida. Por defecto: <prueba>.multi.csig (no sobrescribe la original)."),
    )
    parser_cosign.add_argument(
        "--key", metavar=t("CLAVE_PEM"), default=None, help=t("Clave privada PEM del firmante software.")
    )
    parser_cosign.add_argument(
        "--cert", metavar="CERT_PEM", default=None, help=t("Certificado PEM del firmante software.")
    )
    parser_cosign.add_argument(
        "--module", metavar=t("RUTA"), default=None, help=t("Módulo PKCS#11 para firmar con el DNIe.")
    )
    parser_cosign.add_argument(
        "--ltv", action="store_true", help=t("Incrusta cadena y OCSP del nuevo firmante (CAdES-LT).")
    )
    parser_cosign.add_argument(
        "--chain",
        nargs="+",
        metavar=t("CERTIFICADO"),
        default=None,
        help=t("Certificados emisores para --ltv."),
    )

    # Command: verify
    parser_verify = add_command(
        "verify",
        t("Verifica un archivo de firma digital .csig."),
    )
    parser_verify.add_argument("proof", help=t("Ruta del archivo .csig que contiene la firma."))
    parser_verify.add_argument(
        "--content",
        metavar=t("ARCHIVO"),
        default=None,
        help=t("Ruta del archivo original. Es obligatorio si la firma está separada (detached)."),
    )
    parser_verify.add_argument(
        "--trust",
        nargs="+",
        metavar=t("CERTIFICADO"),
        default=None,
        help=t("Rutas de certificados raíz de confianza, en formato PEM o DER."),
    )
    parser_verify.add_argument(
        "--at",
        metavar=t("FECHA_HORA"),
        default=None,
        help=t("Instante de evaluación, en formato ISO 8601 y zona horaria UTC."),
    )
    parser_verify.add_argument(
        "--json",
        action="store_true",
        help=t("Imprime el resultado como JSON (el código de salida no cambia)."),
    )

    # Command: web
    parser_web = add_command(
        "web",
        t("Inicia la interfaz gráfica web de Notary en el navegador."),
    )
    parser_web.add_argument(
        "--host",
        default="127.0.0.1",
        help=t("Dirección IP de escucha del servidor web (por defecto: 127.0.0.1)."),
    )
    parser_web.add_argument(
        "--port",
        type=int,
        default=5000,
        help=t("Puerto TCP del servidor (por defecto: 5000)."),
    )
    parser_web.add_argument(
        "--no-browser",
        action="store_true",
        help=t("No abrir automáticamente el navegador."),
    )

    return parser


def main(args: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if args is None else args)
    requested = _language_from_argv(argv)
    if requested in i18n.SUPPORTED_LANGUAGES:
        language_scope = i18n.use_language(requested)
    else:
        # No --lang (or an invalid one, which argparse rejects below): keep the
        # language already in force (NOTARY_LANG, or English).
        language_scope = contextlib.nullcontext()
    with language_scope:
        return _main(argv)


def _main(argv: List[str]) -> int:
    parser = build_parser()
    parsed_args = parser.parse_args(argv)

    if not parsed_args.command:
        parser.print_help()
        return 1

    if parsed_args.command == "info":
        from notary.info import run_info
        return run_info(custom_module=parsed_args.module)
    elif parsed_args.command == "sign":
        from notary.sign import run_sign
        return run_sign(
            parsed_args.file,
            fmt=parsed_args.format,
            tsa_urls=parsed_args.tsa,
            out=parsed_args.out,
            key=parsed_args.key,
            cert=parsed_args.cert,
            no_timestamp=parsed_args.no_timestamp,
            module=parsed_args.module,
            ltv=parsed_args.ltv,
            chain=parsed_args.chain,
        )
    elif parsed_args.command == "pin-guard":
        from notary.pin_guard import run_pin_guard
        return run_pin_guard(
            reset=parsed_args.reset, set_failed=parsed_args.set_failed, module=parsed_args.module
        )
    elif parsed_args.command == "cosign":
        from notary.sign import run_sign
        return run_sign(
            parsed_args.file,
            tsa_urls=parsed_args.tsa,
            out=parsed_args.out,
            key=parsed_args.key,
            cert=parsed_args.cert,
            module=parsed_args.module,
            ltv=parsed_args.ltv,
            chain=parsed_args.chain,
            base_proof=parsed_args.proof,
        )
    elif parsed_args.command == "verify":
        from notary.verify import run_verify, verify_json
        return (verify_json if parsed_args.json else run_verify)(
            parsed_args.proof,
            content=parsed_args.content,
            trust=parsed_args.trust,
            at=parsed_args.at,
        )
    elif parsed_args.command == "web":
        from notary.web.app import run_web
        return run_web(
            host=parsed_args.host,
            port=parsed_args.port,
            open_browser=not parsed_args.no_browser,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
