"""One HTTP request of the cloud client, followed across redirects without handing the
account's headers or body to a host that is not eufy's."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from . import const

if TYPE_CHECKING:
    import aiohttp

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_SAME_REQUEST_STATUSES = frozenset({307, 308})
_MAX_REDIRECTS = 10  # aiohttp's own default


@asynccontextmanager
async def async_request(
    http: aiohttp.ClientSession,
    url: str,
    headers: Mapping[str, str],
    *,
    data: str | None = None,
    foreign_headers: Mapping[str, str] | None = None,
) -> AsyncIterator[aiohttp.ClientResponse]:
    """POST ``data`` to ``url`` (GET without ``data``); the response of the last hop.

    Redirects are followed with the requests aiohttp itself would send, all hops within
    one :data:`~.const.HTTP_TIMEOUT_SECONDS`. ``headers`` and ``data`` go on only to https
    on the same host or one of eufy's (:func:`~.const.is_eufy_host`). A redirect elsewhere,
    plain http included, is sent ``foreign_headers`` from there on, or refused with an
    ``aiohttp.ClientError`` that names the host when that is None. Default headers of the
    session itself are not known here and go on every hop.
    """
    import aiohttp  # noqa: PLC0415 - deferred so a cache-only run never imports it
    from yarl import URL  # noqa: PLC0415 - as aiohttp

    deadline = time.monotonic() + const.HTTP_TIMEOUT_SECONDS
    target: str | URL = url
    history: list[aiohttp.ClientResponse] = []
    while True:
        if (left := deadline - time.monotonic()) <= 0:
            raise TimeoutError
        timeout = aiohttp.ClientTimeout(total=left)
        # The session's own following would repeat every header on any host.
        if data is None:
            sent = http.get(target, headers=headers, timeout=timeout, allow_redirects=False)
        else:
            sent = http.post(
                target, headers=headers, data=data, timeout=timeout, allow_redirects=False
            )
        async with sent as resp:
            location = None
            if resp.status in _REDIRECT_STATUSES:
                history.append(resp)
                if len(history) >= _MAX_REDIRECTS:
                    raise aiohttp.TooManyRedirects(history[0].request_info, tuple(history))
                location = resp.headers.get("Location") or resp.headers.get("URI")
            if location is None:
                yield resp
                return
        if resp.status not in _SAME_REQUEST_STATUSES:
            data = None
        here = URL(target)
        try:
            target = here.join(URL(location, encoded=not http.requote_redirect_url))
        except ValueError as err:
            raise aiohttp.InvalidUrlRedirectClientError(
                location,
                "Server attempted redirecting to a location that does not look like a URL",
            ) from err
        if target.scheme not in ("http", "https"):
            raise aiohttp.NonHttpUrlRedirectClientError(location)
        # The names as sent: decoding one that is no valid IDNA raises.
        host = (target.raw_host or "").lower()
        same = host == (here.raw_host or "").lower()
        ours = target.scheme == "https" and (same or const.is_eufy_host(host))
        if not ours and foreign_headers is None:
            raise aiohttp.ClientError(f"redirect to {target.scheme}://{host} not followed")
        if not ours and foreign_headers is not None:
            headers = foreign_headers
        elif target.origin() != here.origin():
            headers = {k: v for k, v in headers.items() if k.lower() != "authorization"}
