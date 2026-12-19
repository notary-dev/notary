"""Local counter of wrong PINs to avoid locking the DNIe.

The DNIe allows 3 consecutive wrong PINs before locking. With OpenSC there is no
way to ask the card how many are left: the DNIe driver does not support that
query (``SC_PIN_CMD_GET_INFO``), and the card only reports after a wrong PIN,
so the ``CKF_USER_PIN_FINAL_TRY`` flag is not reliable. This module keeps the
count on its own: after ``MAX_FAILED_BEFORE_REFUSAL`` consecutive failures it refuses to
ask for another PIN and leaves the card with one attempt to spare.

Only one counter is stored per card (identified by the hash of its serial
number), never the PIN. Limitation: it only counts attempts made with ``notary``;
attempts from other programs are not seen. A correct PIN, or the ``pin-guard`` command,
resets it.
"""

import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import PyKCS11

from notary.i18n import t
from notary.pkcs11_utils import find_pkcs11_module

MAX_FAILED_BEFORE_REFUSAL = 2
CARD_MAX_TRIES = 3


def default_state_file() -> Path:
    """State file: ``NOTARY_STATE_DIR`` if it exists, or the user's data directory."""
    override = os.environ.get("NOTARY_STATE_DIR")
    if override:
        base = Path(override)
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "notary"
    else:
        base = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state"))) / "notary"
    return base / "pin_guard.json"


def token_key(serial: str) -> str:
    """Card identifier: hash of the serial number, so it is not stored in clear."""
    return hashlib.sha256(serial.strip().encode("utf-8")).hexdigest()[:16]


class PinGuard:
    """Counts wrong PINs per card and decides whether another one may be requested."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = Path(path) if path else default_state_file()

    def _load(self) -> dict[str, dict]:
        if not self._path.exists():
            return {}
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise RuntimeError(
                t(
                    "no se puede leer el contador de PIN ({path}): {error}. "
                    "Por seguridad no se pide el PIN; si sabes cuántos intentos quedan, "
                    "usa 'notary pin-guard --set N' para reconstruirlo.",
                    path=self._path,
                    error=error,
                )
            ) from error
        if not isinstance(data, dict):
            raise RuntimeError(
                t("el contador de PIN ({path}) tiene un formato inesperado", path=self._path)
            )
        return data

    def _save(self, data: dict[str, dict]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def failed_attempts(self, serial: str) -> int:
        """Wrong PINs recorded for this card since the last success."""
        entry = self._load().get(token_key(serial), {})
        return int(entry.get("failed", 0))

    def check_allowed(self, serial: str) -> None:
        """Raises ``RuntimeError`` if asking for another PIN would risk the lock."""
        failed = self.failed_attempts(serial)
        if failed >= MAX_FAILED_BEFORE_REFUSAL:
            remaining = max(CARD_MAX_TRIES - failed, 0)
            raise RuntimeError(
                t(
                    "Se han registrado {failed} PIN incorrectos seguidos con este DNIe: "
                    "te quedan como mucho {remaining} intento(s) antes de bloquearlo. "
                    "notary no pide el PIN para no arriesgar el bloqueo. Comprueba el PIN "
                    "en un Punto de Actualización del DNIe (PAD). Si ya lo has cambiado o "
                    "sabes que el contador está completo, ejecuta 'notary pin-guard --reset'.",
                    failed=failed,
                    remaining=remaining,
                )
            )

    def set_failed(self, serial: str, failed: int) -> None:
        data = self._load()
        data[token_key(serial)] = {
            "failed": max(int(failed), 0),
            "updated": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        self._save(data)

    def record_failure(self, serial: str) -> int:
        failed = self.failed_attempts(serial) + 1
        self.set_failed(serial, failed)
        return failed

    def record_success(self, serial: str) -> None:
        if self.failed_attempts(serial) != 0:
            self.set_failed(serial, 0)


def run_pin_guard(
    reset: bool = False,
    set_failed: int | None = None,
    module: str | None = None,
) -> int:
    """Shows, sets (``--set N``) or resets (``--reset``) the counter of the connected card.

    Only reads the token's serial number: it opens no session and asks for no PIN.
    """
    if reset and set_failed is not None:
        print(t("[!] --reset y --set son incompatibles."), file=sys.stderr)
        return 2
    if set_failed is not None and not 0 <= set_failed <= CARD_MAX_TRIES:
        print(t("[!] --set debe estar entre 0 y {maximum}.", maximum=CARD_MAX_TRIES), file=sys.stderr)
        return 2
    try:
        p11 = PyKCS11.PyKCS11Lib()
        p11.load(find_pkcs11_module(module))
        slots = p11.getSlotList(tokenPresent=True)
        if not slots:
            print(t("[!] No se ha detectado ningún DNIe."), file=sys.stderr)
            return 1
        serial = str(p11.getTokenInfo(slots[0]).serialNumber).strip()
        guard = PinGuard()
        if reset:
            guard.set_failed(serial, 0)
        elif set_failed is not None:
            guard.set_failed(serial, set_failed)
        failed = guard.failed_attempts(serial)
    except (OSError, RuntimeError, PyKCS11.PyKCS11Error) as error:
        print(f"[!] {error}", file=sys.stderr)
        return 1

    print(
        t(
            "Fallos de PIN registrados por notary para este DNIe: {failed} de {maximum}",
            failed=failed,
            maximum=CARD_MAX_TRIES,
        )
    )
    if failed >= MAX_FAILED_BEFORE_REFUSAL:
        print(t("notary se niega a pedir el PIN hasta que lo compruebes en un PAD y reinicies el contador."))
    else:
        print(
            t(
                "notary se niega a pedir el PIN a partir de {limit} fallos seguidos.",
                limit=MAX_FAILED_BEFORE_REFUSAL,
            )
        )
    print(t("Aviso: solo cuenta los intentos hechos con notary, no los de otros programas."))
    return 0
