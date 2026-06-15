# CipherVault 🔐

**A local-only, AES-256-GCM encrypted password manager built for cybersecurity professionals.**

CipherVault is a comprehensive password manager with both a **modern Desktop GUI** and a **terminal-based CLI**, designed to demonstrate real-world understanding of cryptography, secure storage, threat modeling, and SOC-style incident logging. All data is encrypted at rest and never leaves your machine.

---

## 🏗️ Architecture

```
Password Manager/
├── ciphervault.py            # Entry point
├── config.json               # KDF params, timeouts, policies
├── requirements.txt          # Python dependencies
│
├── crypto/                   # Cryptographic primitives
│   ├── kdf.py                # PBKDF2-HMAC-SHA256 key derivation
│   ├── aes_gcm.py            # AES-256-GCM encrypt/decrypt
│   └── utils.py              # Secure RNG, password generator
│
├── vault_engine/             # Business logic
│   ├── models.py             # VaultEntry, AuditEvent, VaultData
│   ├── engine.py             # CRUD + search operations
│   ├── audit.py              # Incident-response audit logging
│   └── health.py             # Password health analysis
│
├── storage/                  # Persistence layer
│   └── encrypted_store.py    # Encrypted JSON + tamper detection
│
├── cli/                      # Command-line interface
│   └── commands.py           # CLI commands + session manager
│
├── gui/                      # Desktop GUI application
│   ├── main.py               # GUI entrypoint
│   ├── app_window.py         # Main window and layout
│   ├── dialogs.py            # Master password, entry, health dialogs
│   └── view_models.py        # Secure view-model wrapper around backend
│
└── tests/                    # Unit tests (114 tests)
    ├── test_crypto.py
    ├── test_vault.py
    ├── test_storage.py
    ├── test_health.py
    └── test_audit.py
```

---

## 🛡️ Threat Model

### In Scope — Defended Against

| Threat | Mitigation |
|---|---|
| **Offline brute-force** — attacker steals `vault.enc` and tries to crack the master password | AES-256-GCM encryption + PBKDF2-HMAC-SHA256 at 600,000 iterations makes each guess expensive (~300ms on modern hardware) |
| **Local curious user** — someone with filesystem access but no master password | All vault data (passwords, notes, audit log) is encrypted. No plaintext ever touches disk. |
| **Ciphertext tampering** — attacker modifies the encrypted vault file | AES-GCM authentication tag detects any ciphertext modification |
| **Rollback attack** — attacker replaces vault with an older version | Monotonic `save_counter` inside the encrypted blob is compared with the outer wrapper on load |
| **Integrity bypass** — attacker modifies the integrity metadata | SHA-256 hash of plaintext is recomputed after decryption and compared to stored value |
| **Memory exposure via logs** — secrets leak through terminal output or repr | Passwords are masked in `__repr__`, never logged in audit events, and `getpass` prevents echo |
| **GUI password exposure** — shoulder surfing | Passwords in the GUI are masked by default, shown via click, and auto-hidden after 10s |
| **Clipboard persistence** — copied passwords linger | The GUI automatically clears the system clipboard 30 seconds after copying |
| **Unattended workstation** — session left open | In-memory key is wiped and GUI auto-locks after 15 minutes of inactivity |

### Out of Scope — Documented Limitations

| Threat | Why It's Out of Scope |
|---|---|
| **Active malware / keylogger** | A keylogger can capture the master password as you type it. This requires endpoint protection, not application-level crypto. |
| **Kernel-level compromise** | If the OS kernel is compromised, process memory (including the derived key) can be read. |
| **Memory forensics while unlocked** | Python's garbage collector doesn't guarantee memory zeroing. We do best-effort key wiping on session lock. |
| **Supply chain attacks on dependencies** | We use only `cryptography` (well-audited, PSF-backed). Pin versions and verify hashes in production. |

---

## 🔑 Cryptographic Design

```
Master Password
     │
     ▼
┌─────────────────────────┐
│  PBKDF2-HMAC-SHA256     │◄── Salt (256-bit, random, stored in vault header)
│  600,000 iterations     │◄── Configurable in config.json
│  Output: 256-bit key    │
└─────────────────────────┘
     │
     ▼
┌─────────────────────────┐
│  AES-256-GCM            │◄── Fresh 96-bit nonce per encryption
│  Encrypt vault JSON     │──► Ciphertext + 128-bit Auth Tag
└─────────────────────────┘
     │
     ▼
┌─────────────────────────┐
│  Vault File (.enc)      │
│  ├── version            │
│  ├── kdf params + salt  │  ◄── Public metadata (not secret)
│  ├── nonce + ciphertext │  ◄── Encrypted vault data
│  ├── auth tag           │  ◄── GCM authentication
│  └── SHA-256 hash       │  ◄── Defense-in-depth integrity
└─────────────────────────┘
```

### Why These Primitives?

- **AES-256-GCM**: NIST-approved AEAD cipher. Provides both confidentiality and integrity in a single operation. 256-bit keys resist quantum attacks better than 128-bit.
- **PBKDF2-HMAC-SHA256**: NIST SP 800-132 compliant. 600,000 iterations follows OWASP 2024 guidance. Widely supported and well-understood.
- **96-bit nonces**: NIST-recommended nonce size for GCM. Fresh random nonce per encryption eliminates nonce reuse risk.

---

## 📦 Installation

### Prerequisites
- Python 3.10 or later
- pip

### Setup
```bash
cd "Password Manager"
pip install -r requirements.txt
```

### Verify installation
```bash
python -m pytest tests/ -v
```

---

## 🚀 Usage

### 🖥️ Desktop GUI (Recommended)

To launch the modern desktop application:
```bash
python -m gui.main
```
If you don't have a vault yet, the GUI will prompt you to create a master password. Otherwise, it will ask for your master password to unlock. The GUI features:
- **Auto-lock**: Locks the vault after 15 minutes of inactivity.
- **Clipboard clear**: Clears your clipboard 30 seconds after you copy a password.
- **Secure display**: Passwords are masked until you explicitly click "Show", and auto-hide after 10 seconds.
- **Tamper alerts**: Explicit warning dialogs if the encrypted file has been modified.

### ⌨️ Command Line Interface

You can also use CipherVault entirely from the terminal.

#### Initialize a new vault
```bash
python ciphervault.py init
```
You'll be prompted to set a master password (typed without echo). The encrypted vault is saved as `vault.enc`.

#### Unlock and start a session
```bash
python ciphervault.py unlock
```
After entering your master password, you'll enter an interactive session:

```
ciphervault ❯ add           # Add a new entry
ciphervault ❯ get gmail     # Retrieve an entry
ciphervault ❯ search aws    # Search entries
ciphervault ❯ list          # List all entries
ciphervault ❯ update gmail  # Update an entry
ciphervault ❯ delete old    # Delete an entry
ciphervault ❯ health        # Password health report
ciphervault ❯ log           # View audit log
ciphervault ❯ generate 24   # Generate random password
ciphervault ❯ lock          # Lock and exit
```

### Generate a password (no vault needed)
```bash
python ciphervault.py generate 24
```

### Benchmark KDF performance
```bash
python ciphervault.py benchmark
```

---

## 📋 Demo Walkthrough

### 1. Create a vault and add entries

```bash
$ python ciphervault.py init
# Enter master password (no echo)
# Confirm master password
# ✓ Vault created: vault.enc

$ python ciphervault.py unlock
# Enter master password

ciphervault ❯ add
  Service: gmail.com
  Username: alice@gmail.com
  Generate password? (Y/n): Y
  Generated: Kx9#mPq!vR2&wL5nYzT@
  Tags: personal,email
  ✓ Entry added: gmail.com@alice@gmail.com

ciphervault ❯ add
  Service: aws-prod
  Username: admin
  Generate password? (Y/n): n
  Password: ****
  Tags: critical,cloud-prod
  ✓ Entry added: aws-prod@admin
```

### 2. Run a health report

```bash
ciphervault ❯ health

  ═══════════════════════════════════════════════════════
    CipherVault — Password Health Report
  ═══════════════════════════════════════════════════════

  ▸ No reused passwords detected.
  ▸ WEAK PASSWORDS
    • aws-prod@admin: Too short (8 chars, minimum 16)
  ▸ No stale passwords detected.

  ─────────────────────────────────────────────────────
    Total entries  : 2
    Reused         : 0
    Weak           : 1
    Critical issues: 1     ← aws-prod has 'critical' tag
  ═══════════════════════════════════════════════════════
```

### 3. Demonstrate tamper detection

```bash
# Lock the vault first
ciphervault ❯ lock

# Tamper with the vault file (simulate attacker)
$ python3 -c "
import json
with open('vault.enc') as f:
    data = json.load(f)
data['vault']['ciphertext'] = data['vault']['ciphertext'][:10] + 'TAMPERED' + data['vault']['ciphertext'][18:]
with open('vault.enc', 'w') as f:
    json.dump(data, f)
"

# Try to unlock — tamper detected!
$ python ciphervault.py unlock
  ✗ TAMPER DETECTED or wrong password!
  The vault file may have been modified by an attacker.
```

### 4. View audit log

```bash
ciphervault ❯ log

  ── Audit Log (7 events) ──

  [2026-06-15T19:20:00+00:00]  HEALTH_REPORT_RUN   (host=macbook, user=wasim)  Total: 2, Issues: 1
  [2026-06-15T19:19:30+00:00]  ADD_ENTRY            aws-prod@admin  (host=macbook, user=wasim)
  [2026-06-15T19:19:00+00:00]  ADD_ENTRY            gmail.com@alice  (host=macbook, user=wasim)
  [2026-06-15T19:18:30+00:00]  UNLOCK_SUCCESS       (host=macbook, user=wasim)
  [2026-06-15T19:18:00+00:00]  VAULT_INIT           (host=macbook, user=wasim)  New vault created

# Filter by event type
ciphervault ❯ log ADD_ENTRY
```

---

## ⚙️ Configuration

Edit `config.json` to customize:

```json
{
    "kdf": {
        "function": "pbkdf2-hmac-sha256",
        "iterations": 600000
    },
    "session": {
        "idle_timeout_seconds": 900
    },
    "password_policy": {
        "default_length": 20,
        "require_uppercase": true,
        "require_lowercase": true,
        "require_digits": true,
        "require_symbols": true
    },
    "health": {
        "min_password_length": 16,
        "max_age_days": 90
    },
    "vault_file": "vault.enc"
}
```

### Tuning KDF iterations

Use the benchmark command to find the right balance for your machine:

```bash
$ python ciphervault.py benchmark
  Iterations      Time (ms)       Rating
  ─────────────── ─────────────── ────────────────────
  100,000         40              TOO FAST ✗
  200,000         80              TOO FAST ✗
  400,000         160             Acceptable
  600,000         300             Good ✓
  800,000         450             Strong ✓✓
  1,000,000       600             Strong ✓✓
```

Target: **300–1000ms** for interactive use. Higher = more brute-force resistant.

---

## 💾 Backup & Restore

### Backup
Simply copy the vault file:
```bash
cp vault.enc vault.enc.backup.$(date +%Y%m%d)
```

### Restore
```bash
cp vault.enc.backup.20260615 vault.enc
```

> ⚠️ **Note**: Restoring an older backup may trigger a rollback detection warning. The vault will still be decryptable — you'll just be asked to confirm.

### What to backup
- `vault.enc` — your encrypted vault (the only file with your data)
- `config.json` — your settings (optional, can be recreated)

### What NOT to backup
- Master password — it exists only in your memory
- Derived key — it exists only in process memory during a session

---

## 🏷️ Tags & Risk Labels

Use tags to classify entries for the health report:

| Tag | Meaning |
|---|---|
| `critical` | Business-critical systems (flagged in health report) |
| `financial` | Banking, payment systems (flagged in health report) |
| `cloud-prod` | Cloud production accounts (flagged in health report) |
| `social` | Social media accounts |
| `ctf` | CTF/lab credentials |
| `personal` | Personal accounts |

Entries tagged `critical`, `financial`, or `cloud-prod` that have ANY health issue (weak, reused, stale) are counted as **critical issues** in the health report.

---

## 🧪 Testing

```bash
# Run all 114 tests (including GUI View Models)
python -m pytest tests/ -v

# Run specific test modules
python -m pytest tests/test_crypto.py -v    # Crypto primitives
python -m pytest tests/test_vault.py -v     # CRUD operations
python -m pytest tests/test_storage.py -v   # Encrypted storage
python -m pytest tests/test_health.py -v    # Health analysis
python -m pytest tests/test_audit.py -v     # Audit logging
python -m pytest tests/test_gui_viewmodel.py -v # GUI View Model
```

### Test coverage includes:
- ✅ KDF determinism and parameter validation
- ✅ AES-GCM round-trips and tamper detection
- ✅ Password generator category guarantees
- ✅ CRUD operations with edge cases
- ✅ Search across service/username/tags
- ✅ Encrypted save/load round-trips
- ✅ Ciphertext, tag, and hash tampering
- ✅ Rollback detection via save counter
- ✅ Wrong master password rejection
- ✅ Reused, weak, and stale password detection
- ✅ Critical tag severity escalation
- ✅ Audit event creation, filtering, and serialization

---

## 🔒 Security Features Summary

| Feature | Implementation |
|---|---|
| Encryption at rest | AES-256-GCM (NIST approved) |
| Key derivation | PBKDF2-HMAC-SHA256, 600K iterations |
| Nonce management | Fresh random 96-bit nonce per encryption |
| Master password | Never stored; read with no-echo; wiped from memory |
| Tamper detection | GCM auth tag + SHA-256 integrity hash |
| Rollback detection | Monotonic save counter (inner vs. outer) |
| Audit logging | SOC-style events inside encrypted vault |
| Session timeout | Auto-lock after 15 min idle (GUI and CLI) |
| Clipboard hygiene | Auto-clear 30s after copy (GUI) |
| Signal handling | Graceful Ctrl+C with session cleanup (CLI) |

---

## ⚠️ Limitations & Future Work

- **Python memory management**: Python's GC doesn't guarantee zeroing memory. Sensitive data (key, passwords) may linger in process memory. Consider a Rust/Go rewrite for production use.
- **Single-user only**: No multi-user support, no access controls beyond the master password.
- **No network features**: By design — this is a local-only tool.
- **No 2FA/MFA for vault access**: Could add TOTP or hardware key (YubiKey) support in future.
- **No import/export**: Could add CSV/1Password/KeePass import in future.

---

## 📜 License

This project is designed as a cybersecurity portfolio piece. Use it, learn from it, and customize it for your own demos.

---

*Built with 🛡️ for the security community.*
