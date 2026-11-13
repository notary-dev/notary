"""Servidor web Flask para Notary."""

import os
import secrets
import threading
import time
import webbrowser
from pathlib import Path
from typing import Dict, Tuple

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    render_template,
    request,
    send_file,
)

from notary.i18n import t
from notary.web.services import (
    card_info_service,
    cosign_service,
    ensure_test_certs,
    pin_guard_service,
    sign_service,
    verify_service,
)

# Almacén en memoria para descargas temporales (token -> (filename, bytes, mime_type, timestamp))
DOWNLOAD_CACHE: Dict[str, Tuple[str, bytes, str, float]] = {}
CACHE_LOCK = threading.Lock()
CACHE_TTL = 3600  # 1 hora


def cleanup_download_cache() -> None:
    """Elimina archivos de descarga expirados de la memoria."""
    now = time.time()
    with CACHE_LOCK:
        expired = [token for token, item in DOWNLOAD_CACHE.items() if now - item[3] > CACHE_TTL]
        for token in expired:
            DOWNLOAD_CACHE.pop(token, None)


def store_download(filename: str, data: bytes, mime_type: str) -> str:
    """Guarda un archivo firmado en caché y devuelve un token de descarga."""
    cleanup_download_cache()
    token = secrets.token_urlsafe(24)
    with CACHE_LOCK:
        DOWNLOAD_CACHE[token] = (filename, data, mime_type, time.time())
    return token


def create_app() -> Flask:
    """Crea y configura la aplicación Flask de Notary."""
    base_dir = Path(__file__).resolve().parent
    template_dir = base_dir / "templates"
    static_dir = base_dir / "static"

    app = Flask(
        __name__,
        template_folder=str(template_dir),
        static_folder=str(static_dir),
    )
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024  # 64 MB máximo

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/verify", methods=["POST"])
    def api_verify():
        if "proof_file" not in request.files:
            return jsonify({"error": t("No se ha proporcionado el archivo de firma (.csig o PDF).")}), 400

        proof_file = request.files["proof_file"]
        if not proof_file.filename:
            return jsonify({"error": t("Nombre de archivo de firma no válido.")}), 400

        proof_bytes = proof_file.read()

        content_bytes = None
        content_filename = None
        if "content_file" in request.files:
            c_file = request.files["content_file"]
            if c_file.filename:
                content_bytes = c_file.read()
                content_filename = c_file.filename

        trust_files = []
        if "trust_files" in request.files:
            for tf in request.files.getlist("trust_files"):
                if tf.filename:
                    trust_files.append((tf.filename, tf.read()))

        # Si el usuario solicita usar la Test CA local como ancla de confianza
        if request.form.get("use_test_ca") == "true":
            _, _, ca_path = ensure_test_certs()
            trust_files.append((ca_path.name, ca_path.read_bytes()))

        at_time = request.form.get("at_time", "").strip() or None

        res = verify_service(
            proof_bytes=proof_bytes,
            proof_filename=proof_file.filename,
            content_bytes=content_bytes,
            content_filename=content_filename,
            trust_files=trust_files if trust_files else None,
            at_time=at_time,
        )
        return jsonify(res)

    @app.route("/api/sign", methods=["POST"])
    def api_sign():
        if "document_file" not in request.files:
            return jsonify({"error": t("No se ha adjuntado el documento para firmar.")}), 400

        doc_file = request.files["document_file"]
        if not doc_file.filename:
            return jsonify({"error": t("Nombre de documento no válido.")}), 400

        file_bytes = doc_file.read()
        fmt = request.form.get("format", "detached")
        signer_type = request.form.get("signer_type", "test")

        key_bytes = None
        cert_bytes = None
        use_test_certs = False
        use_dnie = False
        pin = None

        if signer_type == "test":
            use_test_certs = True
        elif signer_type == "software":
            if "key_file" not in request.files or "cert_file" not in request.files:
                return jsonify({"error": t("Faltan la clave privada (.key) o el certificado (.crt).")}), 400
            kf = request.files["key_file"]
            cf = request.files["cert_file"]
            if not kf.filename or not cf.filename:
                return jsonify({"error": t("Ficheros de clave o certificado no válidos.")}), 400
            key_bytes = kf.read()
            cert_bytes = cf.read()
        elif signer_type == "dnie":
            use_dnie = True
            pin = request.form.get("pin", "").strip() or None
        else:
            return jsonify({"error": t("Tipo de firmante desconocido: {signer_type}", signer_type=signer_type)}), 400

        ts_type = request.form.get("timestamp_type", "default")
        no_timestamp = ts_type == "none"
        tsa_urls = None
        if ts_type == "custom":
            custom_urls = request.form.get("custom_tsa", "").split()
            if custom_urls:
                tsa_urls = custom_urls

        ltv = request.form.get("ltv") == "true"

        chain_files = []
        if "chain_files" in request.files:
            for cf in request.files.getlist("chain_files"):
                if cf.filename:
                    chain_files.append((cf.filename, cf.read()))

        res = sign_service(
            file_bytes=file_bytes,
            filename=doc_file.filename,
            fmt=fmt,
            use_test_certs=use_test_certs,
            key_bytes=key_bytes,
            cert_bytes=cert_bytes,
            use_dnie=use_dnie,
            pin=pin,
            tsa_urls=tsa_urls,
            no_timestamp=no_timestamp,
            ltv=ltv,
            chain_files=chain_files if chain_files else None,
        )

        if res.get("success"):
            token = store_download(res["filename"], res["file_bytes"], res["mime_type"])
            return jsonify({
                "success": True,
                "download_token": token,
                "filename": res["filename"],
                "file_size": res["file_size"],
                "log": res["log"],
            })
        else:
            return jsonify({
                "success": False,
                "error": res.get("error", t("Error generando la firma.")),
                "log": res.get("log", ""),
            }), 400

    @app.route("/api/cosign", methods=["POST"])
    def api_cosign():
        if "proof_file" not in request.files or "document_file" not in request.files:
            return jsonify({"error": t("Debes adjuntar la firma previa (.csig) y el documento original.")}), 400

        p_file = request.files["proof_file"]
        d_file = request.files["document_file"]
        if not p_file.filename or not d_file.filename:
            return jsonify({"error": t("Ficheros no válidos.")}), 400

        proof_bytes = p_file.read()
        file_bytes = d_file.read()

        signer_type = request.form.get("signer_type", "test")
        key_bytes = None
        cert_bytes = None
        use_test_certs = False
        use_dnie = False
        pin = None

        if signer_type == "test":
            use_test_certs = True
        elif signer_type == "software":
            if "key_file" not in request.files or "cert_file" not in request.files:
                return jsonify({"error": t("Faltan la clave privada (.key) o el certificado (.crt).")}), 400
            key_bytes = request.files["key_file"].read()
            cert_bytes = request.files["cert_file"].read()
        elif signer_type == "dnie":
            use_dnie = True
            pin = request.form.get("pin", "").strip() or None

        ts_type = request.form.get("timestamp_type", "default")
        no_timestamp = ts_type == "none"
        tsa_urls = None
        if ts_type == "custom":
            custom_urls = request.form.get("custom_tsa", "").split()
            if custom_urls:
                tsa_urls = custom_urls

        ltv = request.form.get("ltv") == "true"
        chain_files = []
        if "chain_files" in request.files:
            for cf in request.files.getlist("chain_files"):
                if cf.filename:
                    chain_files.append((cf.filename, cf.read()))

        res = cosign_service(
            proof_bytes=proof_bytes,
            proof_filename=p_file.filename,
            file_bytes=file_bytes,
            filename=d_file.filename,
            use_test_certs=use_test_certs,
            key_bytes=key_bytes,
            cert_bytes=cert_bytes,
            use_dnie=use_dnie,
            pin=pin,
            tsa_urls=tsa_urls,
            no_timestamp=no_timestamp,
            ltv=ltv,
            chain_files=chain_files if chain_files else None,
        )

        if res.get("success"):
            token = store_download(res["filename"], res["file_bytes"], res["mime_type"])
            return jsonify({
                "success": True,
                "download_token": token,
                "filename": res["filename"],
                "file_size": res["file_size"],
                "log": res["log"],
            })
        else:
            return jsonify({
                "success": False,
                "error": res.get("error", t("Error generando la co-firma.")),
                "log": res.get("log", ""),
            }), 400

    @app.route("/api/download/<token>")
    def api_download(token: str):
        cleanup_download_cache()
        with CACHE_LOCK:
            item = DOWNLOAD_CACHE.get(token)

        if not item:
            abort(404, description=t("El enlace de descarga no existe o ha caducado."))

        filename, data, mime_type, _ = item
        return Response(
            data,
            mimetype=mime_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Length": str(len(data)),
            },
        )

    @app.route("/api/download/test-ca")
    def api_download_test_ca():
        _, _, ca_path = ensure_test_certs()
        return send_file(
            str(ca_path),
            as_attachment=True,
            download_name="test_ca.crt",
            mimetype="application/x-x509-ca-cert",
        )

    @app.route("/api/dnie/info")
    def api_dnie_info():
        return jsonify(card_info_service())

    @app.route("/api/pin-guard", methods=["GET", "POST"])
    def api_pin_guard():
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            action = data.get("action", "get")
            value = data.get("value")
            return jsonify(pin_guard_service(action, value))
        else:
            return jsonify(pin_guard_service("get"))

    return app


def run_web(host: str = "127.0.0.1", port: int = 5000, open_browser: bool = True) -> int:
    """Inicia el servidor web interactivo de Notary."""
    app = create_app()
    url = f"http://{host}:{port}"
    print("=" * 70)
    print(t(" NOTARY WEB — Interfaz gráfica iniciada en {url}", url=url))
    print(t(" Pulsa Ctrl+C para detener el servidor."))
    print("=" * 70)

    if open_browser:
        def _open():
            time.sleep(0.8)
            webbrowser.open(url)

        threading.Thread(target=_open, daemon=True).start()

    try:
        app.run(host=host, port=port, debug=False)
        return 0
    except (KeyboardInterrupt, SystemExit):
        print("\n" + t("Servidor detenido."))
        return 0
    except Exception as e:
        print("\n" + t("[!] Error iniciando servidor web: {error}", error=e))
        return 1


if __name__ == "__main__":
    import sys
    sys.exit(run_web())
