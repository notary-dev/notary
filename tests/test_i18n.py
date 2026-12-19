"""Language selection: English by default, Spanish with ``--lang es`` or ``NOTARY_LANG=es``.

The rest of the suite runs in Spanish (see ``tests/__init__.py``) so the original
texts stay covered; this module covers the English default and the catalogue itself.
"""

import ast
import io
import os
import string
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from notary import cli, i18n
from tools import generate_test_ca

_PACKAGE_DIR = Path(i18n.__file__).resolve().parent
_SPANISH_ONLY_CHARS = set("áéíóúñÁÉÍÓÚÑ¿¡")


def _placeholders(text: str) -> set:
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


def _translated_calls():
    """Yield (file, line, message, keyword names) for every ``t("literal", ...)`` call."""
    for path in sorted(_PACKAGE_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name != "t" or not node.args:
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                yield path.name, node.lineno, first.value, {kw.arg for kw in node.keywords}


def _run(argv, env_lang=None):
    """Run the CLI with a clean language state and return (exit code, stdout, stderr)."""
    env = {k: v for k, v in os.environ.items() if k != i18n.ENV_VAR}
    if env_lang is not None:
        env[i18n.ENV_VAR] = env_lang
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env, clear=True), i18n.use_language(None):
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli.main(argv)
            except SystemExit as exit_error:  # argparse --help / usage errors
                code = exit_error.code
    return code, out.getvalue(), err.getvalue()


class LanguageSelectionTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(i18n.ENV_VAR, None)
        self._previous = i18n.set_language(None)
        self.addCleanup(i18n.set_language, self._previous)

    def test_english_is_the_default(self):
        self.assertEqual(i18n.get_language(), "en")
        self.assertEqual(i18n.t("VEREDICTO"), "VERDICT")

    def test_environment_variable_selects_spanish(self):
        os.environ[i18n.ENV_VAR] = "es"
        self.assertEqual(i18n.get_language(), "es")
        self.assertEqual(i18n.t("VEREDICTO"), "VEREDICTO")

    def test_environment_variable_accepts_locale_style_values(self):
        for value in ("ES", "es_ES", "es-ES.UTF-8", " es "):
            os.environ[i18n.ENV_VAR] = value
            self.assertEqual(i18n.get_language(), "es", value)

    def test_unknown_environment_value_falls_back_to_english(self):
        for value in ("fr", "", "../../etc/passwd"):
            os.environ[i18n.ENV_VAR] = value
            self.assertEqual(i18n.get_language(), "en", value)

    def test_explicit_language_wins_over_environment(self):
        os.environ[i18n.ENV_VAR] = "es"
        i18n.set_language("en")
        self.assertEqual(i18n.get_language(), "en")

    def test_set_language_rejects_unknown_language(self):
        with self.assertRaises(ValueError):
            i18n.set_language("fr")

    def test_use_language_restores_previous_language(self):
        with i18n.use_language("es"):
            self.assertEqual(i18n.get_language(), "es")
        self.assertEqual(i18n.get_language(), "en")

    def test_placeholders_are_filled_in_both_languages(self):
        with i18n.use_language("es"):
            self.assertEqual(i18n.t("=== Firmante {index} de {count} ===", index=1, count=2),
                             "=== Firmante 1 de 2 ===")
        self.assertEqual(i18n.t("=== Firmante {index} de {count} ===", index=1, count=2),
                         "=== Signer 1 of 2 ===")

    def test_unknown_message_is_returned_unchanged(self):
        self.assertEqual(i18n.t("TSA"), "TSA")


class CatalogueTests(unittest.TestCase):
    def test_every_translated_message_has_an_english_text(self):
        missing = [
            f"{file}:{line}: {message!r}"
            for file, line, message, _ in _translated_calls()
            if message not in i18n.CATALOGUE
        ]
        self.assertEqual(missing, [])

    def test_catalogue_is_actually_used(self):
        self.assertGreater(len(list(_translated_calls())), 150)

    def test_translations_keep_the_same_placeholders(self):
        for spanish, english in i18n.CATALOGUE.items():
            self.assertEqual(_placeholders(spanish), _placeholders(english), spanish)

    def test_calls_pass_exactly_the_placeholders_of_the_message(self):
        wrong = [
            f"{file}:{line}: {message!r}"
            for file, line, message, keywords in _translated_calls()
            if keywords and keywords != _placeholders(message)
        ]
        self.assertEqual(wrong, [])

    def test_english_texts_have_no_spanish_characters(self):
        for spanish, english in i18n.CATALOGUE.items():
            self.assertFalse(_SPANISH_ONLY_CHARS & set(english), english)


class CliLanguageTests(unittest.TestCase):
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
        cls.doc.write_bytes(b"english by default")
        cls.proof = cls.dir / "doc.txt.csig"
        code, _, err = _run(
            ["sign", str(cls.doc), "--no-timestamp",
             "--key", str(cls.dir / "signer.key"), "--cert", str(cls.dir / "signer.crt")]
        )
        assert code == 0, err

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _verify_args(self):
        return ["verify", str(self.proof), "--content", str(self.doc),
                "--trust", str(self.dir / "test_ca.crt")]

    def assertEnglish(self, text):
        self.assertFalse(_SPANISH_ONLY_CHARS & set(text), text)

    def test_help_is_english_by_default(self):
        code, out, _ = _run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("Signs a file and adds an RFC 3161 timestamp.", out)
        self.assertIn("--lang", out)
        self.assertEnglish(out)

    def test_subcommand_help_is_english_by_default(self):
        for command in ("info", "sign", "verify", "cosign", "pin-guard", "web"):
            code, out, _ = _run([command, "--help"])
            self.assertEqual(code, 0)
            self.assertEnglish(out)

    def test_help_in_spanish_with_lang_option(self):
        _, out, _ = _run(["--lang", "es", "--help"])
        self.assertIn("Firma un archivo y añade un sello de tiempo RFC 3161.", out)

    def test_help_in_spanish_with_environment_variable(self):
        _, out, _ = _run(["sign", "--help"], env_lang="es")
        self.assertIn("Ruta al archivo a firmar.", out)

    def test_no_command_prints_english_help(self):
        code, out, _ = _run([])
        self.assertEqual(code, 1)
        self.assertIn("Available commands", out)

    def test_invalid_lang_is_rejected(self):
        code, _, err = _run(["--lang", "fr", "verify", "x.csig"])
        self.assertEqual(code, 2)
        self.assertIn("--lang", err)

    def test_sign_output_is_english_by_default(self):
        out_file = self.dir / "english.csig"
        code, out, err = _run(
            ["sign", str(self.doc), "--no-timestamp", "--out", str(out_file),
             "--key", str(self.dir / "signer.key"), "--cert", str(self.dir / "signer.crt")]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("[1] Document", out)
        self.assertIn("SKIPPED (--no-timestamp)", out)
        self.assertIn("WARNING", out)
        self.assertEnglish(out + err)

    def test_sign_errors_are_english_by_default(self):
        code, _, err = _run(["sign", str(self.doc), "--key", "only-key.pem"])
        self.assertEqual(code, 2)
        self.assertIn("--key and --cert must be given together.", err)

    def test_verify_verdict_is_english_by_default(self):
        code, out, _ = _run(self._verify_args())
        self.assertEqual(code, 0, out)
        self.assertIn("[2] Document digest", out)
        self.assertIn("VERDICT: VALID", out)
        self.assertIn("signed by Notary Test Signer", out)
        self.assertNotIn("VEREDICTO", out)
        self.assertEnglish(out)

    def test_verify_invalid_verdict_is_english_by_default(self):
        tampered = self.dir / "tampered.txt"
        tampered.write_bytes(b"something else")
        code, out, _ = _run(["verify", str(self.proof), "--content", str(tampered)])
        self.assertEqual(code, 1)
        self.assertIn("VERDICT: INVALID", out)
        self.assertIn("document modified", out)
        self.assertEnglish(out)

    def test_verify_indeterminate_verdict_is_english_by_default(self):
        code, out, _ = _run(["verify", str(self.proof), "--content", str(self.doc)])
        self.assertEqual(code, 2)
        self.assertIn("VERDICT: INDETERMINATE", out)
        self.assertEnglish(out)

    def test_verify_in_spanish_with_lang_before_the_command(self):
        code, out, _ = _run(["--lang", "es"] + self._verify_args())
        self.assertEqual(code, 0, out)
        self.assertIn("VEREDICTO: VALID", out)
        self.assertIn("[2] Resumen del documento", out)

    def test_verify_in_spanish_with_lang_after_the_command(self):
        code, out, _ = _run(self._verify_args() + ["--lang", "es"])
        self.assertEqual(code, 0, out)
        self.assertIn("VEREDICTO: VALID", out)

    def test_verify_in_spanish_with_environment_variable(self):
        code, out, _ = _run(self._verify_args(), env_lang="es")
        self.assertEqual(code, 0, out)
        self.assertIn("VEREDICTO: VALID", out)

    def test_lang_option_wins_over_environment_variable(self):
        _, out, _ = _run(["--lang", "en"] + self._verify_args(), env_lang="es")
        self.assertIn("VERDICT: VALID", out)

    def test_lang_option_does_not_leak_into_later_calls(self):
        _run(["--lang", "es"] + self._verify_args())
        _, out, _ = _run(self._verify_args())
        self.assertIn("VERDICT: VALID", out)

    def test_pin_guard_argument_errors_are_english_by_default(self):
        code, _, err = _run(["pin-guard", "--reset", "--set", "1"])
        self.assertEqual(code, 2)
        self.assertIn("--reset and --set cannot be combined.", err)


if __name__ == "__main__":
    unittest.main()
