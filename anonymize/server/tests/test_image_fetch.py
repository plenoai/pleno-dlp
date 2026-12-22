"""Remote image fetching: address pinning, size limits, and error status.

The HTTP layer under `_PinnedImageTransport` is replaced by a mock, so these
tests need neither the network nor the NER model.
"""

import asyncio
import base64
import socket

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import src.app as app_module

URL = "https://images.example.com/cat.png"


@pytest.fixture
def resolve(monkeypatch):
    """Answers each lookup with the next address list; returns the lookups made."""

    def install(*answers: list[str]) -> list[str]:
        lookups: list[str] = []

        def fake_getaddrinfo(host, port, *args, **kwargs):
            addrs = answers[min(len(lookups), len(answers) - 1)]
            lookups.append(host)
            return [
                (
                    socket.AF_INET6 if ":" in addr else socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    (addr, port or 0),
                )
                for addr in addrs
            ]

        monkeypatch.setattr(app_module.socket, "getaddrinfo", fake_getaddrinfo)
        return lookups

    return install


@pytest.fixture
def upstream(monkeypatch):
    """Replaces the connecting transport; returns the requests that reach it."""

    def install(handler) -> list[httpx.Request]:
        seen: list[httpx.Request] = []

        def record(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return handler(request)

        monkeypatch.setattr(
            app_module.httpx,
            "AsyncHTTPTransport",
            lambda **kwargs: httpx.MockTransport(record),
        )
        return seen

    return install


class _Chunks(httpx.AsyncByteStream):
    """An unread body, as a real transport returns it; counts the chunks sent."""

    def __init__(self, size: int, count: int) -> None:
        self.size, self.count, self.sent = size, count, 0

    async def __aiter__(self):
        for _ in range(self.count):
            self.sent += 1
            yield b"x" * self.size


def _fetch(url: str = URL) -> tuple[bytes, str]:
    return asyncio.run(app_module._fetch_image(url))


def _png(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200, stream=_Chunks(size=3, count=1), headers={"content-type": "image/png"}
    )


def test_connects_to_the_validated_address(resolve, upstream) -> None:
    # The second answer is what a rebinding DNS server would return.
    lookups = resolve(["1.1.1.1"], ["169.254.169.254"])
    seen = upstream(_png)

    assert _fetch() == (b"xxx", "image/png")
    assert lookups == ["images.example.com"]
    assert [r.url.host for r in seen] == ["1.1.1.1"]
    assert seen[0].headers["host"] == "images.example.com"
    assert seen[0].extensions["sni_hostname"] == "images.example.com"


def test_tries_the_next_validated_address(resolve, upstream) -> None:
    resolve(["2606:4700:4700::1111", "1.1.1.1"])

    def handler(request: httpx.Request) -> httpx.Response:
        if ":" in request.url.host:
            raise httpx.ConnectError("no IPv6 route")
        return _png(request)

    seen = upstream(handler)
    assert _fetch()[0] == b"xxx"
    assert [r.url.host for r in seen] == ["2606:4700:4700::1111", "1.1.1.1"]


def test_ignores_environment_proxy(monkeypatch, resolve, upstream) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("NO_PROXY", "")
    resolve(["1.1.1.1"])
    seen = upstream(_png)
    assert _fetch()[0] == b"xxx"
    assert len(seen) == 1


def test_does_not_follow_redirects(resolve, upstream) -> None:
    resolve(["1.1.1.1"])
    seen = upstream(
        lambda r: httpx.Response(302, headers={"location": "http://169.254.169.254/"})
    )
    with pytest.raises(httpx.HTTPStatusError):
        _fetch()
    assert len(seen) == 1


def test_stops_reading_past_the_limit(monkeypatch, resolve, upstream) -> None:
    monkeypatch.setattr(app_module, "MAX_IMAGE_BYTES", 100)
    resolve(["1.1.1.1"])
    body = _Chunks(size=60, count=50)
    upstream(lambda r: httpx.Response(200, stream=body))
    with pytest.raises(HTTPException) as exc:
        _fetch()
    assert exc.value.status_code == 413
    assert body.sent == 2


def test_rejects_declared_length_before_reading(monkeypatch, resolve, upstream) -> None:
    monkeypatch.setattr(app_module, "MAX_IMAGE_BYTES", 100)
    resolve(["1.1.1.1"])
    body = _Chunks(size=101, count=1)
    upstream(
        lambda r: httpx.Response(200, stream=body, headers={"content-length": "101"})
    )
    with pytest.raises(HTTPException) as exc:
        _fetch()
    assert exc.value.status_code == 413
    assert body.sent == 0


def test_accepts_image_at_the_limit(monkeypatch, resolve, upstream) -> None:
    monkeypatch.setattr(app_module, "MAX_IMAGE_BYTES", 100)
    resolve(["1.1.1.1"])
    upstream(lambda r: httpx.Response(200, stream=_Chunks(size=50, count=2)))
    assert len(_fetch()[0]) == 100


def test_rejects_content_encoding(resolve, upstream) -> None:
    resolve(["1.1.1.1"])
    seen = upstream(
        lambda r: httpx.Response(
            200, stream=_Chunks(1, 1), headers={"content-encoding": "gzip"}
        )
    )
    with pytest.raises(HTTPException) as exc:
        _fetch()
    assert exc.value.status_code == 400
    assert seen[0].headers["accept-encoding"] == "identity"


def test_rejects_malformed_url() -> None:
    with pytest.raises(HTTPException) as exc:
        _fetch("https://example.com:port/a.png")
    assert exc.value.status_code == 400


OPENAI_BODIES = {
    "chat": lambda url: {
        "messages": [
            {
                "role": "user",
                "content": [{"type": "image_url", "image_url": {"url": url}}],
            }
        ]
    },
    "responses": lambda url: {
        "input": [
            {"role": "user", "content": [{"type": "input_image", "image_url": url}]}
        ]
    },
}


@pytest.mark.parametrize("api", OPENAI_BODIES)
def test_proxy_reports_blocked_url_as_400(api) -> None:
    resp = TestClient(app_module.app).post(
        "/api/openai/v1/x", json=OPENAI_BODIES[api]("http://100.64.0.1/a.png")
    )
    assert resp.status_code == 400
    assert resp.json() == {"detail": "Image URL resolves to a disallowed address"}


@pytest.mark.parametrize(
    ("path", "body"),
    [
        (
            "/api/openai/v1/x",
            lambda data: OPENAI_BODIES["chat"](f"data:image/png;base64,{data}"),
        ),
        (
            "/api/openai/v1/x",
            lambda data: OPENAI_BODIES["responses"](f"data:image/png;base64,{data}"),
        ),
        (
            "/api/anthropic/v1/messages",
            lambda data: {
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "image",
                                "source": {
                                    "type": "base64",
                                    "media_type": "image/png",
                                    "data": data,
                                },
                            }
                        ],
                    }
                ]
            },
        ),
        (
            "/api/gemini/v1beta/x",
            lambda data: {
                "contents": [
                    {
                        "parts": [
                            {"inline_data": {"mime_type": "image/png", "data": data}}
                        ]
                    }
                ]
            },
        ),
    ],
)
def test_proxy_rejects_oversized_inline_image(monkeypatch, path, body) -> None:
    monkeypatch.setattr(app_module, "MAX_IMAGE_FIELD_LENGTH", 100)
    resp = TestClient(app_module.app).post(path, json=body("A" * 200))
    assert resp.status_code == 413


def test_redact_limits_image_length() -> None:
    limit = app_module.MAX_IMAGE_FIELD_LENGTH
    full_size = base64.b64encode(bytes(app_module.MAX_IMAGE_BYTES)).decode()
    assert len(f"data:image/jpeg;base64,{full_size}") <= limit

    resp = TestClient(app_module.app).post(
        "/api/redact", json={"image": "A" * (limit + 1)}
    )
    assert resp.status_code == 422
