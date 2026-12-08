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
