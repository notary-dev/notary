"""Limits for requests whose URL comes from a file being verified (OCSP responders in the AIA).

A hostile certificate can name any URL. These checks keep the verifier from being used to probe
the local network: only http(s), no redirects, no private or loopback addresses, and a cap on the
response size. Set ``NOTARY_ALLOW_PRIVATE_URLS=1`` to talk to a responder on a private network.
"""

import ipaddress
import os
import socket
from typing import Any
from urllib.parse import urlsplit

import requests

ALLOW_PRIVATE_ENV = "NOTARY_ALLOW_PRIVATE_URLS"
MAX_RESPONSE_BYTES = 1024 * 1024


class UnsafeUrl(requests.RequestException):
    """The URL may not be contacted (it is not http(s), or it points to a non-public address)."""


def check_url(url: str) -> None:
    """Raises ``UnsafeUrl`` unless ``url`` is an http(s) URL to a public address.

    A name that does not resolve is let through: the request will simply fail.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise UnsafeUrl(f"not an http(s) URL: {url}")
    if os.environ.get(ALLOW_PRIVATE_ENV) == "1":
        return
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or 80)
    except (OSError, UnicodeError):
        return
    for info in infos:
        if not ipaddress.ip_address(str(info[4][0]).split("%")[0]).is_global:
            raise UnsafeUrl(f"{url} points to a non-public address")


def guarded_post(url: str, **kwargs: Any) -> requests.Response:
    """``requests.post`` restricted as described in the module docstring."""
    check_url(url)
    reply = requests.post(url, allow_redirects=False, stream=True, **kwargs)
    status = getattr(reply, "status_code", 200)
    if isinstance(status, int) and 300 <= status < 400:
        raise UnsafeUrl(f"{url} redirects, which is not followed")
    iter_content = getattr(reply, "iter_content", None)
    if iter_content is not None:
        body = b""
        for chunk in iter_content(chunk_size=64 * 1024):
            body += chunk
            if len(body) > MAX_RESPONSE_BYTES:
                raise UnsafeUrl(f"the response from {url} is larger than {MAX_RESPONSE_BYTES} bytes")
        reply._content = body
    return reply
