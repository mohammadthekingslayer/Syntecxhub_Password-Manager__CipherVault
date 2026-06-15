"""
CipherVault — Crypto Module Tests

Tests KDF determinism, AES-GCM round-trips, tamper detection,
nonce uniqueness, and password generation.
"""

import os
import sys

import pytest

# Ensure project root is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.kdf import derive_key, generate_salt, benchmark_kdf
from crypto.aes_gcm import encrypt, decrypt, TamperDetectedError
from crypto.utils import secure_random_bytes, generate_password, constant_time_compare


# ── KDF Tests ──────────────────────────────────────────────────────

class TestKDF:
    """PBKDF2-HMAC-SHA256 key derivation tests."""

    def test_derive_key_returns_32_bytes(self):
        salt = generate_salt()
        key = derive_key("test-password", salt)
        assert isinstance(key, bytes)
        assert len(key) == 32

    def test_derive_key_deterministic(self):
        """Same password + salt + iterations must yield same key."""
        salt = generate_salt()
        key1 = derive_key("my-master-password", salt, iterations=100_000)
        key2 = derive_key("my-master-password", salt, iterations=100_000)
        assert key1 == key2

    def test_derive_key_different_salt_yields_different_key(self):
        salt1 = generate_salt()
        salt2 = generate_salt()
        key1 = derive_key("same-password", salt1, iterations=100_000)
        key2 = derive_key("same-password", salt2, iterations=100_000)
        assert key1 != key2

    def test_derive_key_different_password_yields_different_key(self):
        salt = generate_salt()
        key1 = derive_key("password-one", salt, iterations=100_000)
        key2 = derive_key("password-two", salt, iterations=100_000)
        assert key1 != key2

    def test_derive_key_different_iterations_yields_different_key(self):
        salt = generate_salt()
        key1 = derive_key("same-password", salt, iterations=100_000)
        key2 = derive_key("same-password", salt, iterations=200_000)
        assert key1 != key2

    def test_derive_key_rejects_empty_password(self):
        salt = generate_salt()
        with pytest.raises(ValueError, match="empty"):
            derive_key("", salt)

    def test_derive_key_rejects_short_salt(self):
        with pytest.raises(ValueError, match="16 bytes"):
            derive_key("password", b"short")

    def test_derive_key_rejects_low_iterations(self):
        salt = generate_salt()
        with pytest.raises(ValueError, match="100"):
            derive_key("password", salt, iterations=1000)

    def test_generate_salt_length(self):
        salt = generate_salt(32)
        assert len(salt) == 32

    def test_generate_salt_minimum_length(self):
        with pytest.raises(ValueError):
            generate_salt(8)

    def test_generate_salt_uniqueness(self):
        """Two salts should never be equal (astronomically unlikely)."""
        assert generate_salt() != generate_salt()

    def test_benchmark_kdf_returns_results(self):
        results = benchmark_kdf([100_000, 200_000])
        assert 100_000 in results
        assert 200_000 in results
        assert all(v > 0 for v in results.values())


# ── AES-GCM Tests ──────────────────────────────────────────────────

class TestAESGCM:
    """AES-256-GCM encryption/decryption tests."""

    @pytest.fixture
    def key(self):
        return os.urandom(32)

    def test_round_trip(self, key):
        """Encrypt then decrypt should return original plaintext."""
        plaintext = b"Hello, CipherVault! This is secret data."
        nonce, ciphertext, tag = encrypt(key, plaintext)
        recovered = decrypt(key, nonce, ciphertext, tag)
        assert recovered == plaintext

    def test_round_trip_empty_plaintext(self, key):
        """Empty plaintext should encrypt and decrypt cleanly."""
        nonce, ciphertext, tag = encrypt(key, b"")
        recovered = decrypt(key, nonce, ciphertext, tag)
        assert recovered == b""

    def test_round_trip_large_plaintext(self, key):
        """Test with a large plaintext (1 MB)."""
        plaintext = os.urandom(1024 * 1024)
        nonce, ciphertext, tag = encrypt(key, plaintext)
        recovered = decrypt(key, nonce, ciphertext, tag)
        assert recovered == plaintext

    def test_nonce_is_12_bytes(self, key):
        nonce, _, _ = encrypt(key, b"test")
        assert len(nonce) == 12

    def test_tag_is_16_bytes(self, key):
        _, _, tag = encrypt(key, b"test")
        assert len(tag) == 16

    def test_fresh_nonce_per_call(self, key):
        """Each encryption must use a unique nonce."""
        nonce1, _, _ = encrypt(key, b"same data")
        nonce2, _, _ = encrypt(key, b"same data")
        assert nonce1 != nonce2

    def test_tamper_ciphertext_raises_error(self, key):
        """Modifying ciphertext must cause TamperDetectedError."""
        nonce, ciphertext, tag = encrypt(key, b"secret")
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0xFF
        with pytest.raises(TamperDetectedError):
            decrypt(key, nonce, bytes(tampered), tag)

    def test_tamper_tag_raises_error(self, key):
        """Modifying the auth tag must cause TamperDetectedError."""
        nonce, ciphertext, tag = encrypt(key, b"secret")
        tampered_tag = bytearray(tag)
        tampered_tag[0] ^= 0xFF
        with pytest.raises(TamperDetectedError):
            decrypt(key, nonce, ciphertext, bytes(tampered_tag))

    def test_tamper_nonce_raises_error(self, key):
        """Using wrong nonce must cause TamperDetectedError."""
        nonce, ciphertext, tag = encrypt(key, b"secret")
        wrong_nonce = os.urandom(12)
        with pytest.raises(TamperDetectedError):
            decrypt(key, wrong_nonce, ciphertext, tag)

    def test_wrong_key_raises_error(self, key):
        """Using wrong key must cause TamperDetectedError."""
        nonce, ciphertext, tag = encrypt(key, b"secret")
        wrong_key = os.urandom(32)
        with pytest.raises(TamperDetectedError):
            decrypt(wrong_key, nonce, ciphertext, tag)

    def test_encrypt_rejects_wrong_key_length(self):
        with pytest.raises(ValueError, match="32 bytes"):
            encrypt(b"short-key", b"data")

    def test_decrypt_rejects_wrong_nonce_length(self):
        key = os.urandom(32)
        with pytest.raises(ValueError, match="12 bytes"):
            decrypt(key, b"wrong", b"ct", b"0" * 16)

    def test_decrypt_rejects_wrong_tag_length(self):
        key = os.urandom(32)
        with pytest.raises(ValueError, match="16 bytes"):
            decrypt(key, b"0" * 12, b"ct", b"short")


# ── Utility Tests ──────────────────────────────────────────────────

class TestUtils:
    """Utility function tests."""

    def test_secure_random_bytes_length(self):
        data = secure_random_bytes(64)
        assert len(data) == 64

    def test_secure_random_bytes_uniqueness(self):
        assert secure_random_bytes(32) != secure_random_bytes(32)

    def test_generate_password_default_length(self):
        pw = generate_password()
        assert len(pw) == 20

    def test_generate_password_custom_length(self):
        pw = generate_password(length=32)
        assert len(pw) == 32

    def test_generate_password_has_all_categories(self):
        pw = generate_password(length=24)
        assert any(c.isupper() for c in pw), "Missing uppercase"
        assert any(c.islower() for c in pw), "Missing lowercase"
        assert any(c.isdigit() for c in pw), "Missing digit"
        assert any(not c.isalnum() for c in pw), "Missing symbol"

    def test_generate_password_no_symbols(self):
        pw = generate_password(length=20, symbols=False)
        assert len(pw) == 20
        # All chars should be alphanumeric
        assert all(c.isalnum() for c in pw)

    def test_constant_time_compare_equal(self):
        assert constant_time_compare(b"hello", b"hello") is True

    def test_constant_time_compare_not_equal(self):
        assert constant_time_compare(b"hello", b"world") is False

    def test_constant_time_compare_different_lengths(self):
        assert constant_time_compare(b"short", b"longer-string") is False
