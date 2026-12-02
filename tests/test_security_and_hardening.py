import struct
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from backend.aspb import build_aspb_payload, parse_aspb_payload
from backend.api.deps import require_admin_auth
from backend.api.routes_reports import get_client_ip
from backend.api.schemas import BatchReportRequest, ReportItem
from backend.clustering import create_active_block, evaluate_report, get_or_create_device_reputation, reward_device_reputations
from backend.config import settings
from backend.crypto_signer import generate_ed25519_keypair, sign_aspb_payload, verify_aspb_payload
from backend.models import Base, ServerWhitelist, utc_now_naive
from backend.seeders.vciom_seeder import seed_vciom_pools


def _make_request(headers: dict[str, str], client_host: str) -> Request:
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/report",
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
        "client": (client_host, 12345),
    }
    return Request(scope)


def test_get_client_ip_ignores_spoofed_headers_from_untrusted_peer():
    req = _make_request(
        {
            "CF-Connecting-IP": "198.51.100.99",
            "X-Forwarded-For": "203.0.113.77",
            "X-Real-IP": "192.0.2.55",
        },
        client_host="185.10.20.30",
    )
    assert get_client_ip(req) == "185.10.20.30"


def test_get_client_ip_accepts_proxy_headers_from_trusted_cidr(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", ["127.0.0.1", "10.0.0.0/8"])
    req = _make_request({"X-Forwarded-For": "203.0.113.42, 10.1.2.3"}, client_host="10.24.0.5")
    assert get_client_ip(req) == "203.0.113.42"


def test_require_admin_auth_fail_closed_when_empty(monkeypatch):
    monkeypatch.setattr(settings, "admin_api_key", "")
    with pytest.raises(HTTPException) as exc:
        require_admin_auth("any-key")
    assert exc.value.status_code == 503


def test_require_admin_auth_rejects_wrong_key(monkeypatch):
    monkeypatch.setattr(settings, "admin_api_key", "super-secret-value")
    with pytest.raises(HTTPException) as exc:
        require_admin_auth("wrong-value")
    assert exc.value.status_code == 403
    assert require_admin_auth("super-secret-value") == "super-secret-value"


def test_batch_report_request_max_length_enforced():
    items = [ReportItem(phone_number="79031234567") for _ in range(101)]
    with pytest.raises(Exception):
        BatchReportRequest(device_hash="a" * 32, reports=items)


def test_verify_aspb_payload_rejects_header_tampering_and_body_only_signature():
    priv, pub = generate_ed25519_keypair()
    raw_v1 = build_aspb_payload(10, True, False, [(79001110000, 79001110099, 1, 10)])
    signed_v2 = bytearray(sign_aspb_payload(raw_v1, priv))

    # Tamper version in header (bytes 6..9)
    signed_v2[9] = 99
    valid, _ = verify_aspb_payload(bytes(signed_v2), pub)
    assert valid is False

    # Construct legacy body-only signature
    from backend.crypto_signer import load_private_key
    body = raw_v1[16:]
    header = struct.pack(">4sHIHI", b"ASPB", 2, 10, 1, 0)
    legacy_sig = load_private_key(priv).sign(body)
    valid_legacy, _ = verify_aspb_payload(header + legacy_sig + body, pub)
    assert valid_legacy is False


def test_parse_aspb_payload_rejects_truncated_counts():
    header = struct.pack(">4sHIHI", b"ASPB", 1, 1, 1, 0)
    # Claim 99999 added records while payload has 0 bytes of records
    malicious = header + struct.pack(">I", 99999)
    with pytest.raises(ValueError):
        parse_aspb_payload(malicious)


def test_trusted_seed_weight_preserved_and_whitelist_guards_create_active_block():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    try:
        wl = ServerWhitelist(
            group_key="TEST_WL",
            organization_name="Test Bank",
            category="BANK",
            range_start=74957871774,
            range_end=74957871774,
            is_enabled=True,
            created_at=utc_now_naive(),
        )
        session.add(wl)
        session.commit()

        block, created = create_active_block(
            74957871774, 74957871774, "SINGLE_NUMBER", "Op", "SPAM", session
        )
        assert block is None
        assert created is False

        vciom_res = seed_vciom_pools(session, fetch_web=False)
        assert vciom_res["status"] == "SUCCESS"

        # Trusted seed trust score stays 3.0 after reward_device_reputations
        seed_hash = "seed_abc_1234567890"
        settings.trusted_seed_devices.add(seed_hash)
        try:
            rep = get_or_create_device_reputation(seed_hash.upper(), session)
            assert rep.trust_score == 3.0
            reward_device_reputations({seed_hash}, session)
            session.refresh(rep)
            assert rep.trust_score == 3.0
        finally:
            settings.trusted_seed_devices.discard(seed_hash)
    finally:
        session.close()
