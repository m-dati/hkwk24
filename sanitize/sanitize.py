#!/usr/bin/env python3
# Utility: sanitize.py
# Description: Redact sensitive informations from files or data in input
# Version: 1.0
# Date: 2026-12-30
# Author: M.Dati

import argparse
import hashlib
import math
import re
import sys
from collections import Counter
from pathlib import Path

from regex_patterns import (
    PATTERNS,
    ENTROPY_CANDIDATE,
    ALLOWLIST_PATTERNS,
    RPM_PACKAGE,
    SSH_FP_LINE,
    ANSI_ESCAPE,
    ENTROPY_THRESHOLD,
    ENTROPY_MIN_LENGTH,
)

def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def make_placeholder(label: str, secret: str) -> str:
    """Generate a deterministic, non-reversible placeholder for a secret."""
    short_hash = hashlib.sha256(secret.encode("utf-8", errors="ignore")).hexdigest()[:2].upper()
    return f"<REDACTED_{label}_{short_hash}>"


def is_allowlisted(token: str) -> bool:
    return any(p.search(token) for p in ALLOWLIST_PATTERNS)


def redact_text(
        text: str, 
        entropy_threshold: float = ENTROPY_THRESHOLD, min_entropy_len: int = ENTROPY_MIN_LENGTH
        ) -> tuple[str, dict[str, int]]:

    stats: dict[str, int] = {}

    def record(label: str):
        stats[label] = stats.get(label, 0) + 1

    # Strip ANSI Escape codes before Redacting
    text = ANSI_ESCAPE.sub("", text)

    # Phase 1: Known structured patterns
    for label, pattern in PATTERNS:
        def _repl(match: re.Match, lbl: str = label) -> str:
            groups = match.groups()
            # Non-secret patterns that should be returned unmodified
            if lbl in ("SSH_PUBLIC_KEY", "AZURE_SAS_URL"):
                return match.group(0)
            record(lbl)
            if len(groups) == 0:
                return make_placeholder(lbl, match.group(0))
            elif len(groups) == 2:
                # Keep prefix (e.g., "password="), redact value
                return f"{groups[0]}{make_placeholder(lbl, groups[1])}"
            elif len(groups) == 3:
                # Keep prefix and suffix (e.g., URL scheme/user and "@")
                return f"{groups[0]}{make_placeholder(lbl, groups[1])}{groups[2]}"
            return make_placeholder(lbl, match.group(0))

        text = pattern.sub(_repl, text)

    # Phase 2: Blind high-entropy scan (catches unlabeled random keys/tokens)
    def _entropy_repl(match: re.Match) -> str:
        tok = match.group(0)
        if tok.startswith("<REDACTED_") or len(tok) < min_entropy_len or is_allowlisted(tok):
            return tok
        # skip packages and other RPM-like tokens
        if RPM_PACKAGE.match(match.string, match.start()):
            return tok
        # Check if this token is part of an SSH public key or Azure SAS URL (line context check)
        line_start = match.string.rfind('\n', 0, match.start()) + 1
        line_end = match.string.find('\n', match.end())
        if line_end == -1:
            line_end = len(match.string)
        line = match.string[line_start:line_end]
        # Skip SSH keys
        ssh_prefixes = ['ssh-rsa ', 'ssh-ed25519 ', 'ssh-dss ', 'ecdsa-sha2-', 'sk-ssh-', 'sk-ecdsa-']
        if any(prefix in line for prefix in ssh_prefixes):
            return tok
        # Skip Azure SAS URLs
        if 'blob.storage.azure.net' in line and ('sig=' in line or 'se=' in line):
            return tok
        # Check if token is part of SSH fingerprint (handles splits on ':' and '/')
        fp_window_start = max(0, match.start() - 100)
        fp_window_end = match.end() + 100
        if any(m.start() <= match.start() and match.end() <= m.end()
               for m in SSH_FP_LINE.finditer(match.string, fp_window_start, fp_window_end)):
            return tok
        # Require mix of character classes to avoid redacting long lowercase words/identifiers
        has_upper = any(c.isupper() for c in tok)
        has_lower = any(c.islower() for c in tok)
        has_digit = any(c.isdigit() for c in tok)
        if (has_upper + has_lower + has_digit) < 2:
            return tok
        if shannon_entropy(tok) >= entropy_threshold:
            record("HIGH_ENTROPY")
            return make_placeholder("HIGH_ENTROPY", tok)
        return tok

    text = ENTROPY_CANDIDATE.sub(_entropy_repl, text)
    return text, stats


def main() -> None:
    # Sentinel to distinguish "flag not provided" from "flag without argument"
    _flag_not_provided = 1

    parser = argparse.ArgumentParser(
        description="Redact sensitive information from logs using regex patterns and entropy analysis.",
        usage="%(prog)s [input_file | -i [FILE]] [-o [FILE]]"
    )
    parser.add_argument(
        "input_file", nargs="?",
        help="Input log file (positional, treated as -i/--input)"
    )
    parser.add_argument(
        "-i", "--input", nargs="?", const=None, default=_flag_not_provided,
        help="Input file (default: stdin)"
    )
    parser.add_argument(
        "-o", "--output", nargs="?", const=None, default=_flag_not_provided,
        help="Output file (default: stdout)"
    )
    args = parser.parse_args()

    # At least one parameter must be provided
    if (not args.input_file and args.input == _flag_not_provided and args.output == _flag_not_provided):
        parser.print_help(sys.stderr)
        sys.exit(1)

    # Determine input source
    input_file = args.input if args.input != _flag_not_provided else args.input_file
    if input_file:
        in_path = Path(input_file)
        try:
            raw_text = in_path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            print(f"Error: Input file not found: {input_file}", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"Error reading input file: {e}", file=sys.stderr)
            sys.exit(1)
        in_label = str(in_path)
    else:
        raw_text = sys.stdin.read()
        in_label = "<stdin>"

    # Skip check if input is empty or failed
    if not raw_text.strip():
        sys.exit(0)

    cleaned_text, stats = redact_text(raw_text)

    # Write output
    if args.output != _flag_not_provided:
        # -o was provided (with or without argument)
        if args.output:
            out_path = Path(args.output)
            out_path.write_text(cleaned_text, encoding="utf-8")
            out_label = str(out_path)
        else:
            sys.stdout.write(cleaned_text)
            out_label = "<stdout>"
    else:
        # -o was not provided, default to stdout
        sys.stdout.write(cleaned_text)
        out_label = "<stdout>"

    print(f"Sanitized '{in_label}' -> '{out_label}'", file=sys.stderr)
    if stats:
        for label, count in sorted(stats.items()):
            print(f" - {label}: {count} redacted", file=sys.stderr)
    else:
        print(" - No sensitive patterns detected.", file=sys.stderr)


if __name__ == "__main__":
    main()
