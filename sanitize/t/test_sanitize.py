#!/usr/bin/env python3
"""Unit tests for sanitize.py - validate data structures and core functions."""

import sys
from pathlib import Path

import pytest  # pylint: disable=import-error

# Add parent directory to path to import sanitize module
sys.path.insert(0, str(Path(__file__).parent.parent))

from sanitize import (
    shannon_entropy,
    make_placeholder,
    is_allowlisted,
    redact_text,
    PATTERNS,
    ENTROPY_CANDIDATE,
    ALLOWLIST_PATTERNS,
    ENTROPY_THRESHOLD,
    ENTROPY_MIN_LENGTH,
    RPM_PACKAGE,
    SSH_FP_LINE,
)


class TestShannonEntropy:
    """Test shannon_entropy function."""

    def test_empty_string(self):
        """Empty string should return 0.0 entropy."""
        assert shannon_entropy("") == 0.0

    def test_single_character(self):
        """Single character (no variation) should have 0.0 entropy."""
        assert shannon_entropy("a") == 0.0

    def test_uniform_distribution(self):
        """Identical characters should have zero entropy."""
        assert shannon_entropy("aaaa") == 0.0

    def test_two_characters_equal(self):
        """Two different chars in equal distribution."""
        entropy = shannon_entropy("aaabbb")
        assert entropy > 0.0
        assert entropy <= 1.0

    def test_high_entropy_random(self):
        """High entropy for diverse random-like strings."""
        entropy1 = shannon_entropy("abcdefghijklmnop")
        entropy2 = shannon_entropy("aaaaaaaaaaaaaaaa")
        assert entropy1 > entropy2

    def test_binary_string(self):
        """Binary string (1s and 0s) should have ~1.0 entropy for equal distribution."""
        entropy = shannon_entropy("0101010101")
        assert entropy > 0.9
        assert entropy < 1.1

    def test_entropy_is_positive(self):
        """Entropy should always be non-negative."""
        test_strings = ["xyz", "ABCDEFG", "12345", "aAbBcC"]
        for s in test_strings:
            assert shannon_entropy(s) >= 0.0


class TestMakePlaceholder:
    """Test make_placeholder function."""

    def test_placeholder_format(self):
        """Placeholder should follow <REDACTED_LABEL_XX> format."""
        placeholder = make_placeholder("TEST_LABEL", "secret_value")
        assert placeholder.startswith("<REDACTED_TEST_LABEL_")
        assert placeholder.endswith(">")

    def test_placeholder_deterministic(self):
        """Same secret should produce same placeholder."""
        secret = "my_secret_123"
        p1 = make_placeholder("LABEL", secret)
        p2 = make_placeholder("LABEL", secret)
        assert p1 == p2

    def test_placeholder_different_secrets(self):
        """Different secrets should produce different placeholders."""
        p1 = make_placeholder("LABEL", "secret1")
        p2 = make_placeholder("LABEL", "secret2")
        assert p1 != p2

    def test_placeholder_includes_hash_suffix(self):
        """Placeholder should include 2-char hash suffix."""
        placeholder = make_placeholder("KEY", "test_secret")
        # Format: <REDACTED_KEY_XX> where XX are hex chars
        parts = placeholder.split("_")
        assert len(parts) == 3
        hash_part = parts[2].rstrip(">")
        assert len(hash_part) == 2

    def test_placeholder_handles_unicode(self):
        """Placeholder should handle unicode secrets gracefully."""
        placeholder = make_placeholder("UNICODE", "café_🔒")
        assert placeholder.startswith("<REDACTED_UNICODE_")


class TestIsAllowlisted:
    """Test is_allowlisted function."""

    def test_hex_hash_allowlisted(self):
        """Pure hex strings (MD5/SHA) should be allowlisted."""
        hex_md5 = "5d41402abc4b2a76b9719d911017c592"
        assert is_allowlisted(hex_md5)

    def test_file_path_allowlisted(self):
        """File paths should be allowlisted."""
        paths = [
            "/usr/bin/python",
            "/var/log/syslog",
            "/etc/hostname",
            "/home/user/.ssh",
        ]
        for path in paths:
            assert is_allowlisted(path), f"Path not allowlisted: {path}"

    def test_iso_timestamp_allowlisted(self):
        """ISO 8601 timestamps should be allowlisted."""
        timestamp = "2024-12-27T14:30:45"
        assert is_allowlisted(timestamp)

    def test_arch_identifiers_allowlisted(self):
        """Architecture identifiers should be allowlisted."""
        archs = ["x86_64-linux", "aarch64-gnu", "ppc64le-musl", "s390x-ibm"]
        for arch in archs:
            assert is_allowlisted(arch), f"Arch not allowlisted: {arch}"

    def test_suse_identifiers_allowlisted(self):
        """SUSE product identifiers should be allowlisted."""
        identifiers = [
            "SUSE_Updates_123",
            "SUSE_Linux_Enterprise_Test",
            "SLE_Micro_Product_Build",
        ]
        for ident in identifiers:
            assert is_allowlisted(ident), f"SUSE ident not allowlisted: {ident}"

    def test_random_token_not_allowlisted(self):
        """Random high-entropy tokens should not be allowlisted."""
        random_token = "xK9pL2mQ5nR7sT4vW6yZ"
        assert not is_allowlisted(random_token)


class TestPatternStructure:
    """Test PATTERNS data structure."""

    def test_patterns_is_list(self):
        """PATTERNS should be a list."""
        assert isinstance(PATTERNS, list)

    def test_patterns_not_empty(self):
        """PATTERNS should contain pattern definitions."""
        assert len(PATTERNS) > 0

    def test_each_pattern_has_label_and_regex(self):
        """Each pattern should be a tuple of (label, compiled_regex)."""
        for item in PATTERNS:
            assert isinstance(item, tuple)
            assert len(item) == 2
            label, regex_obj = item
            assert isinstance(label, str)
            # Check it's a compiled regex
            assert hasattr(regex_obj, "search")
            assert hasattr(regex_obj, "sub")

    def test_pattern_labels_are_unique(self):
        """Pattern labels should be unique (or at least identifiable)."""
        labels = [label for label, _ in PATTERNS]
        # Check that common sensitive patterns are present
        expected_labels = [
            "PRIVATE_KEY",
            "SUSE_REGCODE",
            "JWT",
            "AUTH_HEADER",
            "URL_CREDENTIAL",
            "KNOWN_TOKEN",
            "SECRET_KV",
            "PASSWORD_KV",
            "PASSWORD_HASH",
            "CLI_PASSWORD",
            "SSH_PUBLIC_KEY",
            "AZURE_SAS_URL",
        ]
        for expected_label in expected_labels:
            assert expected_label in labels, f"Pattern '{expected_label}' not found in PATTERNS"


class TestAllowlistPatternsStructure:
    """Test ALLOWLIST_PATTERNS data structure."""

    def test_allowlist_patterns_is_list(self):
        """ALLOWLIST_PATTERNS should be a list."""
        assert isinstance(ALLOWLIST_PATTERNS, list)

    def test_allowlist_patterns_not_empty(self):
        """ALLOWLIST_PATTERNS should contain patterns."""
        assert len(ALLOWLIST_PATTERNS) > 0

    def test_allowlist_items_are_compiled_regex(self):
        """Each allowlist item should be a compiled regex."""
        for regex_obj in ALLOWLIST_PATTERNS:
            assert hasattr(regex_obj, "search")
            assert hasattr(regex_obj, "sub")


class TestRegexPatterns:
    """Test regex pattern compilation and matching."""

    def test_entropy_candidate_pattern(self):
        """ENTROPY_CANDIDATE should match alphanumeric strings >= 20 chars."""
        test_cases = [
            ("abcdefghijklmnopqrst", True),  # Exactly 20 chars
            ("abcdefghijklmnopqrstuv", True),  # 22 chars
            ("short", False),  # Too short
            ("abcd_efgh_ijkl_mnopqr", True),  # 20+ with underscores
        ]
        for text, should_match in test_cases:
            match = ENTROPY_CANDIDATE.search(text)
            if should_match:
                assert match is not None, f"Should match: {text}"
            else:
                assert match is None, f"Should not match: {text}"

    def test_rpm_package_pattern(self):
        """RPM_PACKAGE should match standard package names."""
        packages = [
            "gcc.x86_64",
            "openssl.aarch64",
            "kernel.noarch",
            "glibc.i686",
            "systemd.src",
        ]
        for pkg in packages:
            assert (
                RPM_PACKAGE.search(pkg) is not None
            ), f"Should match RPM package: {pkg}"

    def test_ssh_fingerprint_pattern(self):
        """SSH_FP_LINE should match SSH fingerprints."""
        fingerprints = [
            "SHA256:AAAAB3NzaC1yc2EAAAADAQABAAABgQC",
            "SHA384:some/base64/string=",
            "SHA512:AnotherBase64String==",
        ]
        for fp in fingerprints:
            assert (
                SSH_FP_LINE.search(fp) is not None
            ), f"Should match SSH fingerprint: {fp}"


class TestRedactTextBasic:
    """Test redact_text function with basic cases."""

    def test_redact_returns_tuple(self):
        """redact_text should return a tuple of (text, stats)."""
        result = redact_text("No secrets here")
        assert isinstance(result, tuple)
        assert len(result) == 2
        text, stats = result
        assert isinstance(text, str)
        assert isinstance(stats, dict)

    def test_no_secrets_returns_empty_stats(self):
        """Text with no secrets should have empty or minimal stats."""
        text, stats = redact_text("This is a normal log message with no secrets")
        # May have HIGH_ENTROPY if any high-entropy strings match
        # But should not have specific pattern matches
        for label in ["PRIVATE_KEY", "JWT", "PASSWORD_KV"]:
            assert label not in stats, f"Should not detect {label} in normal text"

    def test_redact_private_key(self):
        """Should redact RSA private keys."""
        secret = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQE
-----END PRIVATE KEY-----"""
        text, stats = redact_text(secret)
        assert "PRIVATE KEY" not in text
        assert "<REDACTED_PRIVATE_KEY_" in text
        assert "PRIVATE_KEY" in stats
        assert stats["PRIVATE_KEY"] == 1

    def test_redact_password_kv(self):
        """Should redact password key-value patterns."""
        text, stats = redact_text("password: super_secret_password_123")
        assert "<REDACTED_PASSWORD_KV_" in text
        assert "PASSWORD_KV" in stats

    def test_redact_secret_kv(self):
        """Should redact secret key-value patterns."""
        text, stats = redact_text("api_secret: my_secret_key_12345")
        assert "<REDACTED_SECRET_KV_" in text
        assert "SECRET_KV" in stats

    def test_stats_dictionary_counts(self):
        """Stats should track count of redacted items."""
        # Multiple secrets of same type
        text, stats = redact_text(
            "password=secret1\npassword=secret2\npassword=secret3"
        )
        assert "PASSWORD_KV" in stats
        assert stats["PASSWORD_KV"] == 3


class TestRedactTextEntropy:
    """Test entropy-based redaction in redact_text."""

    def test_high_entropy_redaction(self):
        """High-entropy strings should be redacted."""
        # Create a high-entropy string (random-looking, high entropy)
        # String with mixed case and no special patterns that match SECRET_KV
        high_entropy = "K7bQ9xL2mP5nR7sT4vW6yZ8aB0cD3eF6gH"  # 34 chars, high entropy
        text, stats = redact_text(f"Random value: {high_entropy}")
        # Either HIGH_ENTROPY or other patterns may match
        assert len(stats) > 0

    def test_entropy_threshold_parameter(self):
        """Custom entropy threshold should affect redaction."""
        test_string = "aAbBcCdDeEfFgGhH"  # Mixed case, moderate entropy
        # With low threshold, more strings are redacted
        _, stats_low = redact_text(test_string, entropy_threshold=2.0)
        # With high threshold, fewer strings are redacted
        _, stats_high = redact_text(test_string, entropy_threshold=5.0)
        # Low threshold should have more redactions
        low_count = stats_low.get("HIGH_ENTROPY", 0)
        high_count = stats_high.get("HIGH_ENTROPY", 0)
        assert low_count >= high_count

    def test_min_entropy_len_parameter(self):
        """Minimum entropy length should be respected."""
        short_string = "aAbC"  # Too short
        long_string = "aAbCdDeEfFgGhHiIjJ"  # 18 chars, still might be short
        # With high min length, short tokens are not checked
        text_long, stats = redact_text(long_string, min_entropy_len=20)
        # Tokens shorter than min_entropy_len should not be redacted for entropy
        assert stats.get("HIGH_ENTROPY", 0) == 0

    def test_entropy_allowlist_respected(self):
        """Allowlisted high-entropy strings should not be redacted."""
        # MD5 hash (high entropy but allowlisted)
        md5_hash = "5d41402abc4b2a76b9719d911017c592"
        text, stats = redact_text(f"Hash: {md5_hash}")
        assert "<REDACTED_" not in text
        assert stats.get("HIGH_ENTROPY", 0) == 0


class TestRedactTextAnsiHandling:
    """Test ANSI escape code stripping."""

    def test_ansi_codes_removed(self):
        """ANSI escape codes should be stripped before redaction."""
        # Text with ANSI color codes
        ansi_text = "password: \x1b[31mmy_secret\x1b[0m"
        text, stats = redact_text(ansi_text)
        # ANSI codes should be gone
        assert "\x1b[" not in text
        # But redaction should still happen
        assert "<REDACTED_" in text


class TestRedactTextIntegration:
    """Integration tests for redact_text with complex cases."""

    def test_multiple_patterns_same_text(self):
        """Should handle multiple different patterns in same text."""
        multi_secret_text = """
        JWT token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ
        password: super_secret_123
        https://user:mypass@example.com
        """
        text, stats = redact_text(multi_secret_text)
        # Should have redacted multiple patterns
        assert len(stats) >= 2
        # Text should contain redaction placeholders
        assert text.count("<REDACTED_") > 1

    def test_prefix_suffix_preservation(self):
        """Should preserve prefix/suffix when redacting grouped patterns."""
        text, stats = redact_text("password: super_secret_pass")
        # Should keep "password: " prefix
        assert "password:" in text
        assert "<REDACTED_PASSWORD_KV_" in text

    def test_url_credential_prefix_suffix(self):
        """Should preserve URL scheme and @ in URL credentials."""
        text, stats = redact_text("https://user:password@example.com")
        # Should keep scheme and @
        assert "https://user:" in text
        assert "@example.com" in text
        assert "<REDACTED_" in text
        assert "password" not in text


class TestDefaultConstants:
    """Test default constant values."""

    def test_entropy_threshold_is_float(self):
        """ENTROPY_THRESHOLD should be a reasonable float."""
        assert isinstance(ENTROPY_THRESHOLD, (int, float))
        assert ENTROPY_THRESHOLD > 0
        assert ENTROPY_THRESHOLD < 10  # Bits per char

    def test_min_entropy_len_is_int(self):
        """ENTROPY_MIN_LENGTH should be a reasonable int."""
        assert isinstance(ENTROPY_MIN_LENGTH, int)
        assert ENTROPY_MIN_LENGTH > 0
        assert ENTROPY_MIN_LENGTH < 100


class TestEdgeCases:
    """Test edge cases and boundary conditions."""

    def test_empty_string_redaction(self):
        """Empty string should not cause errors."""
        text, stats = redact_text("")
        assert text == ""
        assert stats == {}

    def test_very_long_text(self):
        """Should handle very long text without crashing."""
        long_text = "log line\n" * 10000
        text, stats = redact_text(long_text)
        assert isinstance(text, str)
        assert isinstance(stats, dict)

    def test_unicode_text(self):
        """Should handle unicode characters gracefully."""
        unicode_text = "password: café_123_🔒_secret"
        text, stats = redact_text(unicode_text)
        assert isinstance(text, str)

    def test_special_regex_characters(self):
        """Special regex characters in text should not break parsing."""
        special_text = "password: $pecial_[chars]*+?^$|\\(){}[]"
        text, stats = redact_text(special_text)
        assert isinstance(text, str)
