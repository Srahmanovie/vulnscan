"""Minimal smoke tests — ensure the modules import and basic helpers work."""

import vulscan as vulnscan
import activescan


def test_modules_import():
    assert vulnscan.TIMEOUT > 0
    assert activescan.DEFAULT_WORDLIST


def test_report_roundtrip():
    r = vulnscan.Report()
    r.add("Headers", "OK", "X-Frame-Options", "DENY")
    r.set_meta("target", "https://example.com")
    d = r.to_dict()
    assert d["meta"]["target"] == "https://example.com"
    assert d["sections"]["Headers"][0]["status"] == "OK"


def test_wordlist_loader_builtin():
    wl = activescan.load_wordlist(None)
    assert len(wl) > 50
    assert ".env" in wl


def test_query_mutation():
    url = "https://example.com/app?id=1&page=2"
    out = activescan._mutate_query(url, "next", "https://evil.test")
    assert "next=https%3A%2F%2Fevil.test" in out
    assert "id=1" in out


def test_wordpress_scan_requires_explicit_authorization():
    import pytest

    with pytest.raises(SystemExit) as exc:
        vulnscan.scan("https://example.com", wordpress=True, authorized=False)
    assert exc.value.code == 2


def test_active_scan_requires_explicit_authorization():
    import pytest

    with pytest.raises(SystemExit) as exc:
        vulnscan.scan("https://example.com", active=True, authorized=False)
    assert exc.value.code == 2


def test_query_mutation_preserves_duplicate_unrelated_parameters():
    url = "https://example.com/app?id=1&id=2&page=2"
    out = activescan._mutate_query(url, "next", "https://safe.example")
    pairs = __import__("urllib.parse", fromlist=["parse_qsl"]).parse_qsl(
        __import__("urllib.parse", fromlist=["urlsplit"]).urlsplit(out).query,
        keep_blank_values=True,
    )
    assert pairs[:3] == [("id", "1"), ("id", "2"), ("page", "2")]
    assert ("next", "https://safe.example") in pairs


def test_target_policy_rejects_non_http_and_credentials():
    import pytest
    import safehttp
    with pytest.raises(safehttp.TargetPolicyError):
        safehttp.canonical_origin("file:///etc/passwd")
    with pytest.raises(safehttp.TargetPolicyError):
        safehttp.canonical_origin("https://user:pass@example.com")


def test_target_policy_blocks_cross_origin_before_request(monkeypatch):
    import ipaddress
    import pytest
    import safehttp
    monkeypatch.setattr(safehttp, "resolve_public",
                        lambda host: {ipaddress.ip_address("93.184.216.34")})
    session = safehttp.ScopedSession("https://example.com")
    with pytest.raises(safehttp.TargetPolicyError):
        session.get("https://other.example/path")


def test_target_policy_rejects_private_dns(monkeypatch):
    import pytest
    import safehttp
    monkeypatch.setattr(safehttp.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 0))])
    with pytest.raises(safehttp.TargetPolicyError):
        safehttp.resolve_public("rebind.example")
