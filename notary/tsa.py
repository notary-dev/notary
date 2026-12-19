"""RFC 3161 client: requests a timestamp over the signature value."""

import os
from collections.abc import Callable
from hashlib import sha256

import requests
from asn1crypto import core, tsp

from notary.i18n import t

DEFAULT_TSA_URLS = [
    # ACCV first: it is the only one in the list whose timestamp VALID accepts.
    "http://tss.accv.es:8318/tsa",
    "https://freetsa.org/tsr",
    "http://timestamp.digicert.com",
    "http://timestamp.sectigo.com",
    "http://timestamp.globalsign.com/tsa/r6advanced1",
    "http://time.certum.pl",
]

_REQUEST_TYPE = "application/timestamp-query"
_REPLY_TYPE = "application/timestamp-reply"


class TimestampError(Exception):
    """The TSA did not return a usable timestamp."""


def new_nonce() -> int:
    """Random 64-bit nonce, always positive."""
    return int.from_bytes(os.urandom(8), "big") >> 1


def build_request(imprint: bytes, nonce: int) -> bytes:
    """Builds a DER TimeStampReq with SHA-256, the nonce and certReq."""
    request = tsp.TimeStampReq(
        {
            "version": "v1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": "sha256"},
                "hashed_message": imprint,
            },
            "nonce": nonce,
            "cert_req": True,
        }
    )
    return request.dump()


def parse_response(response_der: bytes, imprint: bytes, nonce: int) -> bytes:
    """Checks that the response matches our request.

    Returns the token (ContentInfo DER). It does not validate the signature or the chain of the
    TSA: ``verify`` does that.
    """
    try:
        # A rejection response carries no token and TimeStampResp does not accept it
        # whole: only the status is read first.
        status_info = core.load(response_der)[0]
        status = tsp.PKIStatusInfo.load(status_info.dump())["status"].native
        if status not in ("granted", "granted_with_mods"):
            raise TimestampError(t("la TSA ha respondido con estado '{status}'", status=status))

        token = tsp.TimeStampResp.load(response_der)["time_stamp_token"]
        tst_info = token["content"]["encap_content_info"]["content"].parsed
        stamped = tst_info["message_imprint"]
        algorithm = stamped["hash_algorithm"]["algorithm"].native
        if algorithm != "sha256":
            raise TimestampError(t("el sello usa {algorithm}, no sha256", algorithm=algorithm))
        if stamped["hashed_message"].native != imprint:
            raise TimestampError(t("el sello no corresponde al valor de firma enviado"))
        if tst_info["nonce"].native != nonce:
            raise TimestampError(t("el nonce de la respuesta no coincide con el enviado"))
        return token.dump()
    except TimestampError:
        raise
    except Exception as error:
        raise TimestampError(t("respuesta de la TSA mal formada ({error})", error=error))


def request_timestamp(
    signature_value: bytes,
    tsa_urls: list[str],
    post: Callable = requests.post,
    timeout: float = 15.0,
    log: Callable[[str], None] = print,
) -> tuple[bytes, str]:
    """Timestamps the hash of the signature value, trying each TSA in order.

    Returns (DER token, URL of the TSA that answered). If all fail it raises
    TimestampError with the reason for each one.
    """
    imprint = sha256(signature_value).digest()
    failures = []
    for url in tsa_urls:
        nonce = new_nonce()
        try:
            reply = post(
                url,
                data=build_request(imprint, nonce),
                headers={"Content-Type": _REQUEST_TYPE, "Accept": _REPLY_TYPE},
                timeout=timeout,
            )
            reply.raise_for_status()
            token = parse_response(reply.content, imprint, nonce)
        except (requests.RequestException, TimestampError) as error:
            log(t("      {url}: fallo ({error})", url=url, error=error))
            failures.append(f"{url}: {error}")
            continue
        return token, url
    raise TimestampError(t("ninguna TSA ha dado un sello: ") + "; ".join(failures))
