"""``notary verify --json``: the machine-readable report agrees with the exit code and the text."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from notary.verify import verify_with_report
from tests.test_i18n import _run
from tools import generate_test_ca


class VerifyJsonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._tmp.name)
        old = sys.argv
        sys.argv = ["generate_test_ca", "--output-dir", str(cls.dir)]
        try:
            with redirect_stdout(io.StringIO()):
                generate_test_ca.main()
        finally:
            sys.argv = old
        cls.doc = cls.dir / "doc.txt"
        cls.doc.write_bytes(b"machine readable")
        cls.proof = cls.dir / "doc.txt.csig"
        cls.trust = str(cls.dir / "test_ca.crt")
        cls.signer_args = [
            "--key", str(cls.dir / "signer.key"),
            "--cert", str(cls.dir / "signer.crt"),
        ]
        code, _, err = _run(["sign", str(cls.doc), "--no-timestamp", *cls.signer_args])
        assert code == 0, err

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _json(self, args):
        code, out, err = _run(["verify", *args, "--json"])
        return code, json.loads(out), err

    def test_valid_signature(self):
        code, report, _ = self._json([str(self.proof), "--content", str(self.doc), "--trust", self.trust])
        self.assertEqual(code, 0)
        self.assertEqual(report["verdict"], "VALID")
        self.assertEqual(report["exit_code"], 0)
        signer = report["signers"][0]
        self.assertEqual(signer["status"], "VALID")
        self.assertIn("Notary Test Signer", signer["signer"])
        self.assertIn("CAdES detached", signer["format"])
        self.assertIsNone(signer["timestamp"])  # signed with --no-timestamp
        self.assertTrue(signer["math"])
        self.assertTrue(signer["chain"])

    def test_json_mode_prints_nothing_but_json(self):
        _, out, _ = _run(
            ["verify", str(self.proof), "--content", str(self.doc), "--trust", self.trust, "--json"]
        )
        self.assertEqual(out.strip()[0], "{")
        self.assertNotIn("VERDICT:", out)
        json.loads(out)

    def test_invalid_signature(self):
        tampered = self.dir / "tampered.txt"
        tampered.write_bytes(b"something else")
        code, report, _ = self._json([str(self.proof), "--content", str(tampered)])
        self.assertEqual(code, 1)
        self.assertEqual(report["verdict"], "INVALID")
        self.assertEqual(report["signers"][0]["status"], "INVALID")
        self.assertIn("document modified", report["signers"][0]["detail"])

    def test_indeterminate_signature(self):
        code, report, _ = self._json([str(self.proof), "--content", str(self.doc)])
        self.assertEqual(code, 2)
        self.assertEqual(report["verdict"], "INDETERMINATE")
        self.assertEqual(report["signers"][0]["status"], "INDETERMINATE")

    def test_unreadable_file_is_invalid_json(self):
        code, report, _ = self._json([str(self.dir / "missing.csig")])
        self.assertEqual(code, 1)
        self.assertEqual(report["verdict"], "INVALID")
        self.assertEqual(len(report["signers"]), 1)

    def test_keys_stay_english_in_spanish(self):
        code, out, _ = _run(
            ["--lang", "es", "verify", str(self.proof), "--content", str(self.doc),
             "--trust", self.trust, "--json"]
        )
        report = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(report["verdict"], "VALID")
        self.assertIn("signers", report)

    def test_several_signers_give_one_entry_each(self):
        second = self.dir / "second.csig"
        from notary.web.services import cosign_service

        result = cosign_service(
            proof_bytes=self.proof.read_bytes(),
            proof_filename="doc.txt.csig",
            file_bytes=self.doc.read_bytes(),
            filename="doc.txt",
            key_bytes=(self.dir / "short_signer.key").read_bytes(),
            cert_bytes=(self.dir / "short_signer.crt").read_bytes(),
            no_timestamp=True,
        )
        self.assertTrue(result["success"], result)
        second.write_bytes(result["file_bytes"])
        code, report, _ = self._json([str(second), "--content", str(self.doc), "--trust", self.trust])
        self.assertEqual(len(report["signers"]), 2)
        self.assertEqual([s["index"] for s in report["signers"]], [1, 2])
        self.assertEqual(report["verdict"], {0: "VALID", 1: "INVALID", 2: "INDETERMINATE"}[code])
        self.assertIn("2 signers", report["message"])

    def test_verdict_always_matches_the_exit_code(self):
        tampered = self.dir / "t2.txt"
        tampered.write_bytes(b"x")
        for content, trust in ((self.doc, [self.trust]), (tampered, [self.trust]), (self.doc, None)):
            code, report = verify_with_report(
                str(self.proof), content=str(content), trust=trust, echo=False
            )
            self.assertEqual(report["exit_code"], code)
            self.assertEqual(report["verdict"], {0: "VALID", 1: "INVALID", 2: "INDETERMINATE"}[code])


if __name__ == "__main__":
    unittest.main()
