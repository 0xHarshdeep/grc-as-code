"""Sanitisation: secrets/emails/ARNs redacted, non-string counts and config survive."""
from __future__ import annotations

from connectors.base import hash_id, sanitize


def test_access_key_email_and_arn_are_redacted_and_hashed():
    fake_key = "AKIA" + "ABCDEFGHIJKLMNOP"  # known fake, 20 chars total
    email = "alice.admin@example.com"
    arn = "arn:aws:iam::111122223333:user/alice"
    payload = {
        "note": f"leaked key {fake_key} used by {email} on {arn}",
        "items": [{"contact": email, "role_arn": arn}],
    }
    out = sanitize(payload)
    flat = str(out)
    assert fake_key not in flat
    assert email not in flat
    assert arn not in flat
    assert "[REDACTED_AWS_KEY]" in out["note"]
    assert f"user:{hash_id(email)}" in out["note"]
    assert f"arn:redacted:{hash_id(arn)}" in out["note"]
    assert out["items"][0]["contact"] == f"user:{hash_id(email)}"
    assert out["items"][0]["role_arn"] == f"arn:redacted:{hash_id(arn)}"


def test_long_secret_is_redacted():
    secret = "abcdEFGH1234ijklMNOP5678qrstUVWX90yz+/AB"  # 40 chars
    assert len(secret) == 40
    out = sanitize({"blob": f"secret: {secret} end"})
    assert secret not in str(out)
    assert "[REDACTED_LONG_SECRET]" in out["blob"]


def test_non_string_counts_and_structured_config_survive():
    payload = {
        "secret_scanning_enabled": True,
        "open_secret_alerts": 3,
        "secret_alerts": [{"id": "1", "count": 2}],
        "password_policy": {
            "configured": True,
            "min_length": 14,
            "require_symbols": True,
            "max_age_days": 90,
            "reuse_prevention": 24,
        },
        "token_count": 7,
        "total_access_keys": 5,
        "users": [{"is_admin": False, "mfa_enabled": True}],
    }
    out = sanitize(payload)
    assert out["secret_scanning_enabled"] is True
    assert out["open_secret_alerts"] == 3
    assert out["password_policy"] == payload["password_policy"]
    assert out["token_count"] == 7
    assert out["total_access_keys"] == 5
    assert out["users"] == payload["users"]
    # The whole list/dict under a sensitive name is preserved except string leaves.
    assert out["secret_alerts"] == payload["secret_alerts"]


def test_sensitive_key_name_redacts_only_string_leaves():
    payload = {
        "access_key_id": "AKIA" + "ZZZZZZZZZZZZZZZZ",
        "secret": "topsecretvalue",
        "token": "abc123",
        "private_key": "-----BEGIN KEY-----",
        "password": 123,
        "nested": {"api_token": "t0ken", "count": 4, "flags": {"token_enabled": True}},
    }
    out = sanitize(payload)
    assert out["access_key_id"] == "[REDACTED]"
    assert out["secret"] == "[REDACTED]"
    assert out["token"] == "[REDACTED]"
    assert out["private_key"] == "[REDACTED]"
    assert out["password"] == 123
    assert out["nested"]["api_token"] == "[REDACTED]"
    assert out["nested"]["count"] == 4
    assert out["nested"]["flags"]["token_enabled"] is True


def test_hash_id_is_stable_and_not_plaintext():
    email = "person@example.org"
    assert hash_id(email) == hash_id(email)
    assert hash_id(email) != hash_id("other@example.org")
    assert len(hash_id(email)) == 12
    assert email not in hash_id(email)


def test_sanitize_is_idempotent_and_preserves_scalars():
    payload = {"a": 1, "b": 2.5, "c": None, "d": False, "e": ["x", 1, None]}
    once = sanitize(payload)
    assert sanitize(once) == once
    assert once == payload
