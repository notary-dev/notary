"""Pruebas automáticas de la interfaz web de Notary (rutas Flask, API de firma y verificación)."""

import io
import unittest
from pathlib import Path

from notary.web.app import create_app
from notary.web.services import _parse_verification_output, ensure_test_certs


class WebInterfaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_test_certs()
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()

    def test_index_page_loads(self):
        """La página principal carga con código 200 y contiene la interfaz Notary."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")
        self.assertIn("Notary", html)
        self.assertIn("Verify signature", html)
        self.assertIn("Sign document", html)
        self.assertIn("DNIe and PIN Guard", html)

    def test_sign_and_verify_flow_cades(self):
        """Flujo completo de firma CAdES detached y verificación a través de la API."""
        doc_bytes = b"Contenido de prueba para firmar en la web"
        sign_res = self.client.post(
            "/api/sign",
            data={
                "document_file": (io.BytesIO(doc_bytes), "prueba.txt"),
                "format": "detached",
                "signer_type": "test",
                "timestamp_type": "none",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(sign_res.status_code, 200)
        sign_data = sign_res.get_json()
        self.assertTrue(sign_data["success"])
        token = sign_data["download_token"]
        self.assertEqual(sign_data["filename"], "prueba.txt.csig")

        # Descargar el archivo firmado
        dl_res = self.client.get(f"/api/download/{token}")
        self.assertEqual(dl_res.status_code, 200)
        csig_bytes = dl_res.data
        self.assertGreater(len(csig_bytes), 100)

        # Verificar la firma obtenida
        verify_res = self.client.post(
            "/api/verify",
            data={
                "proof_file": (io.BytesIO(csig_bytes), "prueba.txt.csig"),
                "content_file": (io.BytesIO(doc_bytes), "prueba.txt"),
                "use_test_ca": "true",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(verify_res.status_code, 200)
        verify_data = verify_res.get_json()
        self.assertEqual(verify_data["verdict"], "VALID")
        self.assertGreaterEqual(len(verify_data["signers"]), 1)
        self.assertIn("Notary Test Signer", verify_data["signers"][0]["signer"])

    def _sign_detached(self, doc_bytes, name="doc.txt"):
        sign_res = self.client.post(
            "/api/sign",
            data={
                "document_file": (io.BytesIO(doc_bytes), name),
                "format": "detached",
                "signer_type": "test",
                "timestamp_type": "none",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(sign_res.status_code, 200, sign_res.get_json())
        token = sign_res.get_json()["download_token"]
        return self.client.get(f"/api/download/{token}").data

    def test_tampered_document_is_reported_invalid(self):
        """A modified document must never be shown as VALID ("INVALID" contains "VALID")."""
        csig_bytes = self._sign_detached(b"original content")
        verify_res = self.client.post(
            "/api/verify",
            data={
                "proof_file": (io.BytesIO(csig_bytes), "doc.txt.csig"),
                "content_file": (io.BytesIO(b"tampered content"), "doc.txt"),
                "use_test_ca": "true",
            },
            content_type="multipart/form-data",
        )
        data = verify_res.get_json()
        self.assertEqual(data["verdict"], "INVALID")
        self.assertEqual(data["exit_code"], 1)
        self.assertEqual(data["signers"][0]["status"], "INVALID")

    def test_untrusted_signer_is_reported_indeterminate(self):
        doc_bytes = b"no trust anchors given"
        csig_bytes = self._sign_detached(doc_bytes)
        verify_res = self.client.post(
            "/api/verify",
            data={
                "proof_file": (io.BytesIO(csig_bytes), "doc.txt.csig"),
                "content_file": (io.BytesIO(doc_bytes), "doc.txt"),
            },
            content_type="multipart/form-data",
        )
        data = verify_res.get_json()
        self.assertEqual(data["verdict"], "INDETERMINATE")
        self.assertEqual(data["signers"][0]["status"], "INDETERMINATE")

    def test_sign_and_verify_pades(self):
        """Firma PAdES en PDF y verificación posterior."""
        pdf_fixture = Path("tests/fixtures/pdf_object_streams.pdf")
        if not pdf_fixture.exists():
            self.skipTest("No se encontró el archivo de prueba PDF")

        pdf_bytes = pdf_fixture.read_bytes()
        sign_res = self.client.post(
            "/api/sign",
            data={
                "document_file": (io.BytesIO(pdf_bytes), "documento.pdf"),
                "format": "pades",
                "signer_type": "test",
                "timestamp_type": "none",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(sign_res.status_code, 200)
        sign_data = sign_res.get_json()
        self.assertTrue(sign_data["success"])
        token = sign_data["download_token"]

        # Descargar PDF firmado
        dl_res = self.client.get(f"/api/download/{token}")
        self.assertEqual(dl_res.status_code, 200)
        signed_pdf_bytes = dl_res.data

        # Verificar PDF firmado con PAdES
        verify_res = self.client.post(
            "/api/verify",
            data={
                "proof_file": (io.BytesIO(signed_pdf_bytes), "documento.signed.pdf"),
                "use_test_ca": "true",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(verify_res.status_code, 200)
        verify_data = verify_res.get_json()
        self.assertEqual(verify_data["verdict"], "VALID")

    def test_cosign_flow(self):
        """Añadir co-firma en paralelo a un .csig existente."""
        doc_bytes = b"Documento para doble firma"
        sign_res = self.client.post(
            "/api/sign",
            data={
                "document_file": (io.BytesIO(doc_bytes), "contrato.txt"),
                "format": "detached",
                "signer_type": "test",
                "timestamp_type": "none",
            },
            content_type="multipart/form-data",
        )
        csig_token = sign_res.get_json()["download_token"]
        csig_bytes = self.client.get(f"/api/download/{csig_token}").data

        # Co-firmar con un segundo firmante distinto (short_signer)
        second_key = Path("tools/test_certs/short_signer.key").read_bytes()
        second_cert = Path("tools/test_certs/short_signer.crt").read_bytes()

        cosign_res = self.client.post(
            "/api/cosign",
            data={
                "proof_file": (io.BytesIO(csig_bytes), "contrato.txt.csig"),
                "document_file": (io.BytesIO(doc_bytes), "contrato.txt"),
                "signer_type": "software",
                "key_file": (io.BytesIO(second_key), "short_signer.key"),
                "cert_file": (io.BytesIO(second_cert), "short_signer.crt"),
                "timestamp_type": "none",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(cosign_res.status_code, 200)
        cosign_data = cosign_res.get_json()
        self.assertTrue(cosign_data["success"])
        self.assertIn(".multi.csig", cosign_data["filename"])

    def test_pin_guard_endpoints(self):
        """Endpoints de lectura y modificación del contador de PIN Guard."""
        get_res = self.client.get("/api/pin-guard")
        self.assertEqual(get_res.status_code, 200)
        data = get_res.get_json()
        self.assertIn("failures", data)
        self.assertIn("max_allowed", data)

        post_res = self.client.post(
            "/api/pin-guard",
            json={"action": "reset"},
        )
        self.assertEqual(post_res.status_code, 200)
        self.assertEqual(post_res.get_json()["failures"], 0)

    def test_download_test_ca(self):
        """Descarga de la autoridad certificadora de prueba."""
        res = self.client.get("/api/download/test-ca")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"BEGIN CERTIFICATE", res.data)


class VerificationOutputParsingTests(unittest.TestCase):
    """``_parse_verification_output`` turns the text printed by ``verify`` into JSON."""

    _SPANISH = (
        "[1] Formato ....................... CAdES detached, 1 firmante(s)\n"
        "[2] Resumen del documento ......... 0a1b2c3d...4e5f6a7b coincide con messageDigest (OK)\n"
        "[3] Firmante ...................... Common Name: Notary Test Signer\n"
        "      signingCertificateV2 ........ Coincide con el certificado (OK)\n"
        "[4] Firma matemática .............. RSA PKCS#1 v1.5 / SHA256 (OK)\n"
        "VEREDICTO: {verdict} — detalle\n"
    )
    _ENGLISH = (
        "[1] Format ........................ CAdES detached, 1 signer(s)\n"
        "[2] Document digest ............... 0a1b2c3d...4e5f6a7b matches messageDigest (OK)\n"
        "[3] Signer ........................ Common Name: Notary Test Signer\n"
        "      signingCertificateV2 ........ Matches the certificate (OK)\n"
        "[4] Mathematical signature ........ RSA PKCS#1 v1.5 / SHA256 (OK)\n"
        "VERDICT: {verdict} — detail\n"
    )

    def test_each_verdict_is_read_in_both_languages(self):
        for template in (self._SPANISH, self._ENGLISH):
            for code, verdict in ((0, "VALID"), (1, "INVALID"), (2, "INDETERMINATE")):
                parsed = _parse_verification_output(template.format(verdict=verdict), code)
                self.assertEqual(parsed["verdict"], verdict)
                self.assertEqual(parsed["signers"][0]["status"], verdict)
                self.assertTrue(parsed["verdict_message"].startswith(verdict))

    def test_steps_are_read_in_both_languages(self):
        for template in (self._SPANISH, self._ENGLISH):
            signer = _parse_verification_output(template.format(verdict="VALID"), 0)["signers"][0]
            self.assertIn("CAdES detached", signer["format"])
            self.assertIn("0a1b2c3d...4e5f6a7b", signer["digest"])
            self.assertEqual(signer["signer"], "Common Name: Notary Test Signer")
            self.assertIn("RSA PKCS#1 v1.5", signer["math"])

    def test_exit_code_decides_the_verdict(self):
        """The text can never upgrade a failed verification to VALID."""
        parsed = _parse_verification_output("VEREDICTO: VALID — texto manipulado\n", 1)
        self.assertEqual(parsed["verdict"], "INVALID")

    def test_several_signers_are_split_and_the_final_verdict_is_reported(self):
        for header, final in (
            ("=== Firmante {i} de 2 ===", "VEREDICTO FINAL"),
            ("=== Signer {i} of 2 ===", "FINAL VERDICT"),
            ("=== Firma PDF {i} de 2 ===", "VEREDICTO FINAL"),
            ("=== PDF signature {i} of 2 ===", "FINAL VERDICT"),
        ):
            text = (
                header.format(i=1) + "\n" + self._ENGLISH.format(verdict="VALID")
                + header.format(i=2) + "\n" + self._ENGLISH.format(verdict="INVALID")
                + final + ": INVALID (2 signers; 1: VALID, 2: INVALID)\n"
            )
            parsed = _parse_verification_output(text, 1)
            self.assertEqual(parsed["verdict"], "INVALID")
            self.assertEqual([s["status"] for s in parsed["signers"]], ["VALID", "INVALID"])
            self.assertIn("2 signers", parsed["verdict_message"])

    def test_output_without_a_verdict_line_is_not_reported_as_valid(self):
        parsed = _parse_verification_output("Traceback ...\n", 1)
        self.assertEqual(parsed["verdict"], "INVALID")
        self.assertEqual(parsed["signers"][0]["status"], "INVALID")


if __name__ == "__main__":
    unittest.main()
