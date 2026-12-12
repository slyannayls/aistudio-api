"""A locally discovered proxy must be verified without NO_PROXY bypass."""

import httpx
import pytest

from aistudio_api import config


@pytest.mark.parametrize(
    "status,expected",
    [(204, "http://127.0.0.1:7890"), (200, "http://127.0.0.1:7890"), (503, None)],
)
def test_auto_proxy_uses_explicit_httpx_transport(monkeypatch, status, expected):
    import socket
    import urllib.request

    for key in [
        "AISTUDIO_PROXY",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setattr(config, "_read_windows_system_proxy", lambda: None)

    class Port:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def settimeout(self, t):
            pass

        def connect_ex(self, addr):
            return 0 if addr[1] == 7890 else 1

    monkeypatch.setattr(socket, "socket", lambda *a, **kw: Port())
    seen = []

    class Probe:
        def __init__(self, **kwargs):
            seen.append(kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def head(self, url):
            return httpx.Response(status)

    monkeypatch.setattr(httpx, "Client", Probe)
    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *a: (_ for _ in ()).throw(
            AssertionError("urllib bypasses explicit proxies under NO_PROXY")
        ),
    )
    assert config.discover_proxy_url() == expected
    assert seen and seen[0]["trust_env"] is False
    assert seen[0]["proxy"] == "http://127.0.0.1:7890"
