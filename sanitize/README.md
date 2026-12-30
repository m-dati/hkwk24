# Redact secrets and passwords in logs

## Description

`sanitize.py`

Is a **zero-dependency Python utility** using only standard library modules (`re`, `math`, `hashlib`, `sys`, `collections`, `pathlib`),
to detect passwords, secrets, keys and similar private codes, eventually present in log files or text provided in input,
providing in output the same text with all the secrets redacted.

Main scope is to sanitize input text, from files or pipeline, providing the same text clean and secure for automatic log inspection, from bots and AI agents or also for security audits. This application has been formulated mainly for openQA tests logs and Linux system logs; however, the same data structure could be properly refactored and reorganized for other environments, with minimal code and data changes.

## About

- Version: 1.0.0 (2026-12-30)
- Author: M.Dati (mdati@suse.de)
- Co-authored by: AI/LLMs

### Syntax

```bash
sanitize.py [input_file | -i [FILE]] [-o [FILE]]
```

| Option         | Description                                                  |
| -------------- | ------------------------------------------------------------ |
| `input_file`   | Input log file (positional, optional)                        |
| `-i, --input`  | Input file; omit for stdin (can use `-i` alone for stdin)    |
| `-o, --output` | Output file; omit for stdout (can use `-o` alone for stdout) |

**Common Workflows**

```bash
# File to file
sanitize.py autoinst.log -o cleaned.log

# File to stdout (pipe)
sanitize.py autoinst.log | less

# Stdin to stdout (explicitly)
cat $path_to_log | sanitize.py -i

# Stdin to file
cat $path_to_log | sanitize.py -o cleaned.log
curl [options] $remote_log_url | sanitize.py -o cleaned.log

# Explicit input and output
sanitize.py -i autoinst.log -o cleaned.log
```

E.g.:

```bash
curl -sfSL https://openqa.suse.de/tests/26422867/file/autoinst-log.txt | sanitize.py -o cleaned.log
```

**In/Out Behavior**

- **Input:** Reads from file (if provided as argument) or stdin (if piped or no arguments given).
- **Empty input:** If input is empty or contains only whitespace, the script exits with status 0 (success) without writing anything, allowing pipelines to continue without error.
- **Output:** Sanitized log written to `[output.log]` if provided, otherwise streamed to `stdout`.
- **Redaction summary:** Per-category summary counts (e.g., `HIGH_ENTROPY`, `PASSWORD_KV`, `PASSWORD_HASH`) are printed to `stderr`, to keep `stdout` clean.

## Overview & Architecture

`sanitize.py` works through a **two-steps pipeline**:

1. **Phase 1 (`PATTERNS`):** Deterministic regex rules for structured credentials, keys, and secrets.
2. **Phase 2 (`ENTROPY_CANDIDATE`):** Shannon entropy scanning for unstructured high-entropy tokens, protected by context guards inside `_entropy_repl()` and regex allowlists in `ALLOWLIST_PATTERNS`.

All redacted values are replaced via `make_placeholder()` with deterministic tags formatted as `<REDACTED_<LABEL>_<N-char-SHA256>>`; the trailing N chars allow to correlate occurrences of the same secret across log lines without exposing the secret itself. The script writes the sanitized log to stdout or a specified output path and prints a per-category summary count to stderr.

---

## Project Structure

- **`sanitize.py`:** Main redaction utility. Implements the two-phase pipeline (`redact_text()` function) and I/O handling. Imports all patterns and parameters from `regex_patterns.py`.
- **`regex_patterns.py`:** Compiled regex patterns and entropy configuration module. Contains:
  - `PATTERNS`: Deterministic rules for structured credentials (Phase 1)
  - `ENTROPY_CANDIDATE`: Pattern for identifying candidate tokens (Phase 2)
  - `ALLOWLIST_PATTERNS`: False-positive guards
  - `RPM_PACKAGE`, `SSH_FP_LINE`: Context-specific guards
  - `ANSI_ESCAPE`: ANSI escape sequence stripper
  - **`ENTROPY_THRESHOLD`**, **`ENTROPY_MIN_LENGTH`**: Entropy scanning parameters (see Phase 2 section)

---

## Phase 1: Deterministic `PATTERNS` & Exceptions

Phase 1 targets known secret formats before entropy scanning runs. All patterns are defined in `regex_patterns.py` as the `PATTERNS` list:

- **Covered Secret Types (Redacted):**
  - Multi-line private keys (RSA, OPENSSH, EC, PGP, etc.)
  - SUSE/YaST/SCC registration codes (`SUSEConnect -r`, `--regcode`, `regcode=`)
  - JWTs, `Authorization` headers, and URL credentials
  - Cloud/VCS tokens (`AKIA...`, `gh*_...`, `glpat-...`)
  - Generic key-value secrets (`SECRET_KV`), CLI password flags, and `PASSWORD_KV`
  - Linux shadow/crypt password hashes (`PASSWORD_HASH`)

- **Non-Secret Patterns (Preserved, Not Redacted):**
  - **`SSH_PUBLIC_KEY`:** SSH public keys (`ssh-rsa`, `ssh-ed25519`, `ssh-dss`, ECDSA variants, security keys). Public keys are intentionally public by design and redacting them breaks log readability without security benefit. Full key (up to 683+ chars for RSA-4096) is matched as a single unit to prevent Phase 2 entropy fragmentation.
  - **`AZURE_SAS_URL`:** Azure Blob Storage SAS (Shared Access Signature) URLs. These are time-limited tokens logged by Azure for audit trails and are not secrets. Matching as complete URLs prevents partial redaction of `sig=`, `se=`, `sv=` parameters.

- **Key Exceptions & Refinements Applied:**
  - **`PASSWORD_KV` separation & negative lookaheads:** Split from `SECRET_KV` with horizontal whitespace matching (`[ \t]*` to avoid bleeding across newlines) and negative lookaheads to preserve non-secret prompts and status messages (`Retype`, `password updated successfully`, `do not match`, ANSI escape sequences like `^[[0m`, and regex fragments like `\s*`).
  - **`pwd` removed from generic secrets:** Prevents false positives on Linux working directory paths (`PWD=/...`).
  - **`json_cmd_token` exclusion:** Added a negative lookbehind `(?<!json_cmd_)token` in `SECRET_KV` so openQA's `json_cmd_token="..."` is preserved while `access_token`, `auth_token`, and generic `token` remain redacted.
  - **Log-escaped `PASSWORD_HASH` handling:** Matches `\\*\$(?:1|2[aby]|5|6|y|argon2(?:i|d|id))\\*\$[^\s:\"']+` so both standard `$6$...` and `autoinst.log`-escaped `\$6\$...` hashes (including `/` and `.` in salts/digests) are redacted cleanly as a single placeholder instead of being split and partially redacted.

---

## Phase 2: Entropy Scanner (`ENTROPY_CANDIDATE`) & Context Guards

Unstructured tokens are evaluated using Shannon entropy. The `ENTROPY_CANDIDATE` pattern is defined in `regex_patterns.py`:

$$H = -\sum p_i \log_2(p_i)$$

- **Entropy Parameters:**
  - **`ENTROPY_THRESHOLD` (default: `4.5` bits/char):** Shannon entropy threshold for high-entropy detection. Higher values are more lenient (fewer redactions); lower values are stricter (more redactions). Range: 0–8 bits/char (8 = maximum entropy, 0 = no variation).
    - `4.0`: More aggressive; catches moderately random strings
    - `4.5`: Balanced default; tuned for openQA/Linux logs
    - `5.0`: More lenient; avoids redacting some mixed-case identifiers
  - **`ENTROPY_MIN_LENGTH` (default: `24` chars):** Minimum length of token before entropy is evaluated. Prevents redacting short strings. Must be ≥20 to be meaningful given `ENTROPY_CANDIDATE` pattern.
  - **Character class requirement:** Tokens must have ≥2 of: uppercase, lowercase, digits (prevents redacting long lowercase words or all-uppercase acronyms)
- **Regex Tightening (`ENTROPY_CANDIDATE`):**
  - Narrowed from `\b[A-Za-z0-9+/=_\-]{20,}\b` to `\b[A-Za-z0-9+_\-]{20,}={0,2}\b` (with optional `(?<!json_cmd_token=\")` lookbehind).
  - Removing `/` from the middle prevents swallowing full paths and Perl `qr/...` regexes; restricting `=` to optional trailing Base64 padding prevents gluing parameter names (`regexp=...`) onto their values.
- **Context Guards in `_entropy_repl(match)`:** Because `ENTROPY_CANDIDATE` splits tokens on `.`, `:`, and `/`, multiple checks run directly against `match.string` before `is_allowlisted(tok)`:
  1. **Already-redacted guard:** Immediately skips tokens starting with `<REDACTED_` to prevent double-redaction.
  2. **RPM package guard (`RPM_PACKAGE`):** Pattern defined in `regex_patterns.py`. Matches `[A-Za-z]\S*\.(?:x86_64|noarch|aarch64|ppc64le|s390x|i[56]86|src)\b` from `match.start()`, protecting dot-split package names (e.g., `polkit-default-privs-1550+20261120.58e827e-160100.1.1.noarch`, `python313-Twisted-26.10.0-1.1.noarch`) without bleeding across whitespace.
  3. **SSH public key line guard:** Checks the full line context for SSH key type prefixes (`ssh-rsa `, `ssh-ed25519 `, etc.). If found, the entire line is skipped from entropy redaction (Phase 1 already handled these in full as `SSH_PUBLIC_KEY`).
  4. **Azure SAS URL line guard:** Checks if the line contains `blob.storage.azure.net` with SAS parameters (`sig=`, `se=`). If found, tokens on that line are skipped (Phase 1 already handled these in full as `AZURE_SAS_URL`).
  5. **Public SSH host key fingerprint guard (`SSH_FP_LINE`):** Pattern defined in `regex_patterns.py`. Matches `SHA(?:256|384|512):[A-Za-z0-9+/]+={0,2}` across a local window around the match so public fingerprints containing `/` or `:` (RSA, ECDSA, ED25519, MLDSA44-ED25519) remain intact rather than being partially redacted.

---

## `ALLOWLIST_PATTERNS` Exceptions

Tokens that pass the `_entropy_repl()` context guards are checked against `ALLOWLIST_PATTERNS` (defined in `regex_patterns.py`) before entropy calculation:

| Category                        | Pattern / Scope                                                                                                                                     | Purpose                                                                                    |
| :------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------- |
| **Baseline**                    | Hex hashes (`32–64` chars), standard Linux paths (`/usr/`, `/var/`, `/etc/`, etc.), CPU arch prefixes (`x86_64-`, `aarch64-`, etc.), ISO timestamps | Standard non-secret system output                                                          |
| **openQA local URLs & markers** | `/uploadlog/`, `^10\.0\.2\.2:\d+/`, `SCRIPT_FINISHED`, `^regexp=qr/`                                                                                | Temporary openQA asset URLs and `testapi::wait_serial` markers                             |
| **openQA test/build names**     | Distro + version/SP + optional cloud/flavor (`Azure\|GCE\|EC2\|BYOS`) + arch + `-Build\d+-`, plus dot-split fragment fallback                       | Prevents redacting full job names and post-dot fragments (e.g., `16.1-EC2-BYOS-...`)       |
| **SUSE repositories**           | `^(?:SUSE_(?:Updates\|Products\|Linux_Enterprise)\|SLE-Product-)[A-Za-z0-9._-]+$`                                                                   | IBS / Maintenance update repository names in `zypper` and URLs                             |
| **openQA needles & tags**       | `(?i)[a-z0-9_]+(?:[-_][a-z0-9_]+){2,}(?:[-_]\d{8})?`                                                                                                | Needle image filenames ending in `-YYYYMMDD` and shorter `mustmatch` tags                  |
| **PascalCase identifiers**      | `^(?:[A-Z][a-z0-9]+){3,}$`                                                                                                                          | Long multi-word function/algorithm names (e.g., `GenerateRandomNumberViaNist800Algorithm`) |

## Examples: What Gets Redacted vs. Preserved

| Input                                             | Output                                            | Reason                                                     |
| :------------------------------------------------ | :------------------------------------------------ | :--------------------------------------------------------- |
| `ssh-rsa AAAAB3NzaC1yc2E...` (256+ chars)         | `ssh-rsa AAAAB3NzaC1yc2E...` (unchanged)          | SSH public keys are not secrets; full key preserved        |
| `password=MySecretPass123`                        | `password=<REDACTED_PASSWORD_KV_AB>`              | Password value redacted; `password=` prefix preserved      |
| `SUSEConnect -r ABC123DEF456`                     | `SUSEConnect -r <REDACTED_SUSE_REGCODE_12>`       | Registration code redacted                                 |
| `https://...blob.storage.azure.net?sig=abc123...` | (unchanged)                                       | Azure SAS URLs are time-limited; preserved for log context |
| `eyJhbGciOiJIUzI1NiIs...` (JWT)                   | `<REDACTED_JWT_CD>`                               | JWT token redacted                                         |
| `Authorization: Bearer token_xyz`                 | `Authorization: Bearer <REDACTED_AUTH_HEADER_EF>` | Bearer token redacted; header prefix preserved             |
| `sha256:ABCDEF0123456789...` (SSH fingerprint)    | `sha256:ABCDEF0123456789...` (unchanged)          | Public SSH fingerprints preserved; not secrets             |
| `aB1cD2eF3gH4iJ5kL6mN7oP8` (high entropy)         | `<REDACTED_HIGH_ENTROPY_GH>`                      | Unlabeled high-entropy string redacted by Phase 2          |

---

## Use Cases: AI, Security Reviews & openQA Integration

### AI Agent Support

Sanitized logs enable safe use of LLM-based debugging and analysis agents (Claude, ChatGPT, etc.):

- **Automatic log inspection:** Paste openQA test logs into AI agents without exposing production credentials
- **Root cause analysis:** Let AI analyze failures without risk of leaking registration codes, tokens, or passwords
- **Report generation:** Create sanitized incident reports shareable across teams and in security reviews

**Example:**

```bash
# Fetch openQA logs from a jobs list and sanitize them, before other elaborations
for job in $osd_jobs_ids_list; do
  echo $job
  curl -sfSL "https://openqa.suse.de/tests/$job/file/autoinst-log.txt" \
    | sanitize.py -o cleaned.${job}.autoinst-log.txt;
done
# Then safely share or upload the cleaned logs to AI tools or else.
```

Logs can be streamed and processed directly from a remote source in a pipeline, or buffered locally prior to sanitization.  
Direct processing is more secure because it avoids saving raw files locally and eliminates the need for extra post-processing steps.

### Security & Compliance

- **Pre-publication review:** Sanitize logs before attaching to bug reports, GitHub issues, or mailing lists
- **Compliance audits:** Redact sensitive data for GDPR/SOC2 reviews without manual effort
- **CI/CD integration:** Insert into test pipelines to prevent accidental credential leaks in build artifacts

### openQA Log Analysis

openQA test logs (especially `serial0.txt`, `serial_terminal.txt`, `autoinst-log.txt`) often contain:

- SSH public keys from `authorized_keys` deployments (to preserve, not secrets)
- URLs from cloud deployments (to preserve, not secrets)
- Registration codes from SUSE package managers (redacted; actual secrets)
- Bearer tokens and API credentials (redacted; actual secrets)

The sanitizer preserves readability of non-sensitive debugging info while removing actual secrets.

---

## Design Rationale: Why Some Things Are NOT Redacted

### SSH Public Keys

- **Why preserve?** SSH public keys are **cryptographically published by design**. Redacting them breaks log readability without any security benefit.
- **Security model:** The security of SSH relies on the private key being private. Public keys are shared by definition (`.pub` files, `authorized_keys`, OpenSSH banners).
- **Practical impact:** Removing public keys makes system deployment logs harder to debug and audit, since they're proof of which keys are authorized.

### Azure SAS (Shared Access Signature) URLs

- **Why preserve?** SAS tokens are:
  - **Time-limited** by design (default 1 hour, configurable)
  - **Revocable** (can be invalidated anytime)
  - **Logged by Azure** (audit trails record all usage anyway)
  - **Intentionally included in URLs** for access control in distributed systems
- **Security model:** SAS differs from long-lived credentials. Its security relies on time-based expiration, not secrecy from logs.
- **Practical impact:** Azure test logs need readable SAS URLs for debugging storage access issues. Partial redaction (breaking `sig=` values) made logs unusable for analysis.

### SSH Fingerprints

- **Why preserve?** SSH fingerprints (SHA256/384/512) are **public proof of identity**, not secrets.
- **Use case:** OpenSSH displays them in logs: `The authenticity of host ... can't be established. ED25519 key fingerprint is ...`
- **Impact:** Redacting them removes audit trail of which keys were actually authorized.

---

## Testing & Customization

### Running Tests

```bash
cd sanitize/
python3 -m pytest t/test_sanitize.py -v
```

The test suite covers:

- Shannon entropy calculation
- Placeholder generation (deterministic)
- Allowlist behavior
- Pattern structure and correctness
- Redaction of real-world secret types
- Entropy threshold and length parameters
- ANSI escape code handling
- Edge cases (empty input, very long text, unicode, special chars)

**Current status:** 48 test cases, all passing.

### Customization

**Add a new secret type pattern:**

1. Edit `regex_patterns.py` → add tuple to `PATTERNS` list with `(label, re.compile(...))`
2. Test with real samples from your environment
3. Add allowlist pattern if needed to prevent false positives

**Adjust entropy parameters:**

Edit `regex_patterns.py` and modify the entropy constants at the bottom of the file:

```python
ENTROPY_THRESHOLD = 4.5    # Bits per character (↓ = stricter, ↑ = lenient)
ENTROPY_MIN_LENGTH = 24    # Minimum token length before entropy check
```

Or programmatically override defaults in `redact_text()` calls:

```python
cleaned, stats = redact_text(text, entropy_threshold=4.0, min_entropy_len=20)
```

See **Phase 2: Entropy Parameters** section above for tuning guidance.

---

## References

- **openQA:** https://github.com/os-autoinst/os-autoinst-distri-opensuse
- **Repository:** [add GitHub/GitLab URL here when pushed]
- **SUSE Security:** https://www.suse.com/security/

---
