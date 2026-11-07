"""Pruebas automáticas de la interfaz web de Notary (rutas Flask, API de firma y verificación)."""

import io
import unittest
from pathlib import Path

from notary.web.app import create_app
from notary.web.services import ensure_test_certs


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
        self.assertIn("Verificar firma", html)
        self.assertIn("Firmar documento", html)
        self.assertIn("DNIe y PIN Guard", html)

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


if __name__ == "__main__":
    unittest.main()
