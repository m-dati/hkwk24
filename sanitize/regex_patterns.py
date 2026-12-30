#!/usr/bin/env python3
# Module: regex_patterns.py
# Description: Compiled regex patterns for secret and sensitive data detection
# Used by: sanitize.py
import re

# ---------------------------------------------------------------------------
# 1. Deterministic Regex Rules (Order matters: most specific / multi-line first)
# ---------------------------------------------------------------------------
PATTERNS = [
    # Multi-line private keys (RSA, OPENSSH, EC, PGP, etc.)
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    # SUSE / YaST / SCC Registration Codes (e.g., SUSEConnect -r <code_here>)
    (
        "SUSE_REGCODE",
        re.compile(
            r"(?i)(SUSEConnect[^\n]*?(?:-r|--regcode)[=\s]+|regcode[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9\-]{8,40})"
        ),
    ),
    # JWTs (three base64url segments separated by dots)
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    # Authorization headers (Bearer / Basic / Token)
    (
        "AUTH_HEADER",
        re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([A-Za-z0-9\-._~+/=]{8,})"),
    ),
    # Credentials embedded in URLs (e.g., https://user:password@registry.suse.com)
    (
        "URL_CREDENTIAL",
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/]+:)([^@\s/]+)(@)"),
    ),
    # Well-known cloud / VCS token prefixes
    (
        "KNOWN_TOKEN",
        re.compile(r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|glpat-[A-Za-z0-9\-_]{20,})\b"),
    ),
    # Generic key=value / key: value secrets (CLI flags, YAML, JSON, env logs)
    (
        "SECRET_KV",
        re.compile(
            r"(?i)((?:(?<!json_cmd_)token|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|secret|api[_-]?secret|api[_-]?key)"
            r"[\"']?[ \t]*[:=][ \t]*[\"']?)"
            r"([^\s\"',;&}]{4,})"
        ),
    ),
    # Password assignments (with proper exceptions for common false positives)
    (
        "PASSWORD_KV",
        re.compile(
            r"(?i)((?:password|passwd)"
            r"[\"']?[ \t]*[:=][ \t]*[\"']?)"
            r"(?!\\{1,2}s\*|Retype\b|passwords?[ \t]+(?:updated[ \t]+successfully|"
            r"do[ \t]?n['o]t[ \t]+match|unchanged)\b)"
            r"([^\s\"',;&}]{4,})"
        ),
    ),
    # password hashes
    (
        "PASSWORD_HASH",
        re.compile(
            r"\\*\$(?:1|2[aby]|5|6|y|argon2(?:i|d|id))\\*\$[^\s:\"']+"
        ),
    ),
    # CLI password flags (e.g. --password mypass)
    (
        "CLI_PASSWORD",
        re.compile(r"(?i)((?:--password|--passwd|--token|--secret)\s+)([^\s]+)"),
    ),
    # Public SSH keys (not secrets - matched whole to prevent Phase 2 fragmentation)
    (
        "SSH_PUBLIC_KEY",
        re.compile(
            r"(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+|sk-ssh-ed25519|"
            r"sk-ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/]+=*(?:\s|$)"
        ),
    ),
    # Azure Blob Storage SAS URLs (time-limited, logged by Azure, not secrets)
    (
        "AZURE_SAS_URL",
        re.compile(r"https://[a-zA-Z0-9\-]+\.blob\.storage\.azure\.net[^\s]*\?[^\s]*(?:sig|se|sv)=[^\s&]*"),
    ),
]

# Common false positives in Linux/openQA logs to skip during entropy checks
ALLOWLIST_PATTERNS = [
    re.compile(r"^[0-9a-f]{32,64}$", re.IGNORECASE),  # Plain hex MD5/SHA hashes (optional: remove to redact)
    re.compile(r"^/(?:usr|var|etc|lib|opt|tmp|home|root|sys|proc|dev)/"),  # File paths
    re.compile(r"^(?:x86_64|aarch64|ppc64le|s390x)-"),
    re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"),  # ISO timestamps
    re.compile(r":\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d*)?/"),
    # openQA test/job names (full names AND post-dot fragments like "1-EC2-BYOS-x86_64-Build1046-...")
    re.compile(
        r"(?i)(?:(?:sles?|sle?-micro|leap|tumbleweed)"
        r"(?:-(?:1[125]-SP\d+|[1-9]\d{0,2}\.\d{1,2}))?|\d+)"
        r"(?:-(?:Online|Full|(?:Azure|GCE|EC2)(?:-(?:BYOS|CHOST)){0,2}))*"
        r"(?:-(?:x86_64|ppc64le|s390x|aarch64))?"
        r"-build\d+"
    ),
    # Hyphenated repo/package names
    re.compile(r"^(?:[A-Z][a-z]+|[A-Z]{2,})(?:-(?:[A-Z][a-z]+|[A-Z]{2,}|\d+)){2,}$"),
    # SSH / crypto algorithm names
    re.compile(r"^(?:diffie-hellman|ecdh-sha|hmac-sha|curve25519|aes\d+)-"),
    # SUSE products identifiers
    re.compile(r"^(?:SUSE_(?:Updates|Products|Linux_Enterprise)|SLE)[A-Za-z0-9._-]+$"),
    # openQA needle names and tags
    re.compile(r"[a-z0-9_]+(?:[-_][a-z0-9_]+){2,}(?:[-_]20\d{6})?"),
    # Crypto/RNG algorithm log identifiers (not secrets)
    re.compile(r"^(?:[A-Z][a-z0-9]+){3,}$"),
    # openQA local paths
    re.compile(r"/uploadlog/"),
    # openQA script markers
    re.compile(r"SCRIPT_FINISHED"),
]

RPM_PACKAGE = re.compile(r"[A-Za-z]\S*\.(?:x86_64|noarch|aarch64|ppc64le|s390x|i[56]86|src)\b")
SSH_FP_LINE = re.compile(r"SHA(?:256|384|512):[A-Za-z0-9+/]+={0,2}")
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# ---------------------------------------------------------------------------
# 2. Entropy Scanning Parameters
# ---------------------------------------------------------------------------
# Candidate tokens for blind entropy scanning (alphanumeric + common base64/key chars)
ENTROPY_CANDIDATE = re.compile(r"\b[A-Za-z0-9+_\-]{20,}={0,2}\b")

ENTROPY_THRESHOLD = 4.5  # Shannon entropy threshold, bits per character, for high-entropy token detection
ENTROPY_MIN_LENGTH = 24  # Minimum length of token before entropy is evaluated
