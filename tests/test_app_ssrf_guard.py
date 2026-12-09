"""Regression tests for finding F-005: the SSRF guard in app/zt_app.py (SI-10, OWASP A10)."""
import importlib.util

import pytest
from conftest import ROOT

spec = importlib.util.spec_from_file_location("zt_app", ROOT / "app" / "zt_app.py")
zt_app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zt_app)


@pytest.mark.parametrize("url", [
    "file:///var/opt/azcmagent/tokens/x.key",                 # the original F-005 vector
    "gopher://localhost:40342/",
    "http://localhost:40342/metadata/identity/oauth2/token",  # Arc HIMDS
    "http://127.0.0.1:40342/",
    "http://2130706433:40342/",                               # 127.0.0.1 as a decimal integer
    "http://[::1]:40342/",
    "http://169.254.169.254/metadata/instance",               # Azure IMDS
    "http://10.0.2.2/", "http://192.168.56.1/",               # private ranges
    "http:///nohost",
])
def test_internal_or_non_http_targets_are_rejected(url):
    assert zt_app.ssrf_reject_reason(url), f"should be blocked: {url}"


def test_public_ip_literal_is_allowed():
    assert zt_app.ssrf_reject_reason("https://93.184.215.14/") == ""


@pytest.mark.parametrize("url", [
    "http://100.64.0.1/",                                     # RFC 6598 shared address space (carrier-grade NAT), first host
    "http://100.127.255.254:40342/",                          # ... and last host: still not the public internet
])
def test_shared_address_space_is_rejected(url):
    assert zt_app.ssrf_reject_reason(url), f"should be blocked: {url}"


def test_public_neighbours_of_shared_space_are_allowed():
    assert zt_app.ssrf_reject_reason("http://100.63.255.254/") == ""
    assert zt_app.ssrf_reject_reason("http://100.128.0.1/") == ""


@pytest.mark.parametrize("url", [
    "http://2130706433:40342/",                               # 127.0.0.1 as one decimal integer
    "http://0x7f000001:40342/",                               # ... as one hex integer
    "http://0x7f.1/",                                         # hex first octet, then the rest as one number
    "http://0177.0.0.1/",                                     # leading zero means octal: 0177 = 127
    "http://127.1/",                                          # short form: 127.0.0.1
    "http://0xA9.0xFE.0xA9.0xFE/",                            # 169.254.169.254 (Azure IMDS) in hex octets
    "http://025177524776/",                                   # 169.254.169.254 as one octal integer
])
def test_legacy_numeric_ipv4_forms_are_rejected_as_internal_on_every_os(url):
    # The reason must not depend on the platform resolver (issue #20): Linux resolves these,
    # Windows does not, so the guard normalises them itself before calling getaddrinfo.
    assert "internal" in zt_app.ssrf_reject_reason(url), url


def test_out_of_range_numeric_host_is_rejected():
    assert zt_app.ssrf_reject_reason("http://4294967296/")   # 2**32 is not an IPv4 address


def test_public_address_in_integer_form_is_not_called_internal():
    # 93.184.215.14 as one integer; how it then resolves is up to the platform, but it is not internal.
    assert "internal" not in zt_app.ssrf_reject_reason("http://1572394766/")


# --- DNS rebinding (issue #21): the fetch must connect to the address that was vetted ---------

PUBLIC = "93.184.215.14"


def _rebinding_resolver(monkeypatch):
    """First lookup answers with a public IP, every later one with loopback (0-TTL rebinding)."""
    import socket
    calls = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        calls.append(host)
        ip = PUBLIC if len(calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    return calls


def _recording_connect(monkeypatch):
    import socket
    connected = []

    def fake_create_connection(address, *args, **kwargs):
        connected.append(address)
        raise ConnectionRefusedError("test: no real network")

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    return connected


@pytest.mark.parametrize("url,port", [("http://rebind.example/x?y=1", 80), ("https://rebind.example/", 443),
                                      ("http://rebind.example:8080/", 8080)])
def test_fetch_connects_to_the_vetted_address_not_a_second_lookup(monkeypatch, url, port):
    lookups = _rebinding_resolver(monkeypatch)
    connected = _recording_connect(monkeypatch)
    code, body = zt_app.guarded_fetch(url)
    assert lookups == ["rebind.example"]                   # resolved once, by the guard
    assert connected == [(PUBLIC, port)]                    # and the fetch used that answer
    assert all(host != "127.0.0.1" for host, _ in connected)
    assert (code, body) == (502, {"error": "ConnectionRefusedError"})


def test_blocked_target_never_connects(monkeypatch):
    connected = _recording_connect(monkeypatch)
    assert zt_app.guarded_fetch("http://127.0.0.1:40342/")[0] == 400
    assert connected == []


def test_https_keeps_sni_and_certificate_checks_on_the_hostname(monkeypatch):
    import socket
    sentinel = object()
    monkeypatch.setattr(socket, "create_connection", lambda address, *a, **k: sentinel)
    seen = {}

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            seen["sock"], seen["server_hostname"] = sock, server_hostname
            return sock

    conn = zt_app._PinnedHTTPSConnection("rebind.example", pinned_ip=PUBLIC, timeout=1)
    conn._context = FakeContext()
    conn.connect()
    assert seen == {"sock": sentinel, "server_hostname": "rebind.example"}


def test_plain_http_sends_the_original_host_header():
    conn = zt_app._PinnedHTTPConnection("rebind.example", port=8080, pinned_ip=PUBLIC)
    conn.putrequest("GET", "/")
    assert b"Host: rebind.example:8080" in b"".join(conn._buffer)
