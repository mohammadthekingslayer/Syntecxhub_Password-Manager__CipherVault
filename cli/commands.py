"""
CipherVault CLI - Command-line interface with session management.

Provides all user-facing commands: init, unlock, add, get, search,
update, delete, health, log, generate, benchmark.

Security notes:
- Master password is read with getpass (no terminal echo).
- Derived key is held in memory only during an active session.
- Session auto-locks after configurable idle timeout.
- Ctrl+C is handled gracefully to wipe session state.
"""

import argparse
import getpass
import json
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Ensure project root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.kdf import derive_key, generate_salt, benchmark_kdf
from crypto.aes_gcm import TamperDetectedError
from crypto.utils import generate_password
from vault_engine.models import VaultData, VaultEntry
from vault_engine.engine import (
    add_entry, get_entry, update_entry, delete_entry,
    search_entries, list_entries, DuplicateEntryError, EntryNotFoundError,
)
from vault_engine.audit import log_event, get_events, format_event
from vault_engine.health import generate_report, format_report
from storage.encrypted_store import (
    save_vault, load_vault, create_new_vault,
    IntegrityError, RollbackDetectedError, VaultFileNotFoundError,
)


# ── ANSI color helpers ──────────────────────────────────────────────

class Colors:
    """ANSI escape codes for terminal coloring."""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'


def colored(text: str, color: str) -> str:
    return f"{color}{text}{Colors.RESET}"


# ── Banner ──────────────────────────────────────────────────────────

BANNER = f"""
{Colors.CYAN}{Colors.BOLD}
   ██████╗██╗██████╗ ██╗  ██╗███████╗██████╗ ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗
  ██╔════╝██║██╔══██╗██║  ██║██╔════╝██╔══██╗██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝
  ██║     ██║██████╔╝███████║█████╗  ██████╔╝██║   ██║███████║██║   ██║██║     ██║
  ██║     ██║██╔═══╝ ██╔══██║██╔══╝  ██╔══██╗╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║
  ╚██████╗██║██║     ██║  ██║███████╗██║  ██║ ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║
   ╚═════╝╚═╝╚═╝     ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝  ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝
{Colors.RESET}
{Colors.DIM}  Local-Only Password Manager • AES-256-GCM • PBKDF2-HMAC-SHA256{Colors.RESET}
"""


# ── Configuration loader ───────────────────────────────────────────

def load_config() -> dict:
    """Load configuration from config.json, falling back to defaults."""
    config_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        'config.json',
    )
    defaults = {
        'kdf': {'function': 'pbkdf2-hmac-sha256', 'iterations': 600000},
        'session': {'idle_timeout_seconds': 900},
        'password_policy': {
            'default_length': 20,
            'require_uppercase': True,
            'require_lowercase': True,
            'require_digits': True,
            'require_symbols': True,
        },
        'health': {'min_password_length': 16, 'max_age_days': 90},
        'vault_file': 'vault.enc',
    }
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r') as f:
                loaded = json.load(f)
            # Merge loaded over defaults (shallow per top-level key)
            for key in defaults:
                if key in loaded:
                    if isinstance(defaults[key], dict) and isinstance(loaded[key], dict):
                        defaults[key].update(loaded[key])
                    else:
                        defaults[key] = loaded[key]
        except (json.JSONDecodeError, OSError):
            pass  # Fall back to defaults silently
    return defaults


# ── Session manager ────────────────────────────────────────────────

class Session:
    """
    Manages an unlocked vault session with idle timeout.

    The derived key is held in memory and wiped after timeout
    or explicit lock.
    """

    def __init__(self, vault_data: VaultData, key: bytes,
                 kdf_params: dict, vault_path: str, config: dict):
        self.vault_data = vault_data
        self._key = key
        self.kdf_params = kdf_params
        self.vault_path = vault_path
        self.config = config
        self.timeout = config.get('session', {}).get('idle_timeout_seconds', 900)
        self._last_activity = time.time()

    def touch(self):
        """Update last activity timestamp."""
        self._last_activity = time.time()

    def is_expired(self) -> bool:
        """Check if session has exceeded idle timeout."""
        return (time.time() - self._last_activity) > self.timeout

    def save(self):
        """Persist vault to disk."""
        save_vault(self.vault_path, self.vault_data, self._key, self.kdf_params)

    def lock(self):
        """Wipe key from memory (best-effort in Python)."""
        if self._key:
            # Overwrite the key bytes in memory (best-effort)
            self._key = b'\x00' * len(self._key)
            self._key = None
        self.vault_data = None

    @property
    def key(self) -> bytes:
        return self._key


# ── CLI command handlers ───────────────────────────────────────────

def cmd_init(args, config: dict):
    """Initialize a new encrypted vault."""
    vault_path = args.vault_file or config.get('vault_file', 'vault.enc')

    if os.path.exists(vault_path):
        print(colored(f"✗ Vault file already exists: {vault_path}", Colors.RED))
        print(f"  Delete it first or use a different path with --vault-file.")
        return

    print(colored("◆ Creating a new CipherVault", Colors.CYAN))
    print()

    # Master password input
    master_pw = getpass.getpass("  Enter master password: ")
    if len(master_pw) < 8:
        print(colored("✗ Master password must be at least 8 characters.", Colors.RED))
        return

    confirm_pw = getpass.getpass("  Confirm master password: ")
    if master_pw != confirm_pw:
        print(colored("✗ Passwords do not match.", Colors.RED))
        return

    kdf_config = config.get('kdf', {})
    kdf_params = {
        'function': kdf_config.get('function', 'pbkdf2-hmac-sha256'),
        'iterations': kdf_config.get('iterations', 600000),
        'salt': generate_salt(),
    }

    print()
    print(f"  KDF: {kdf_params['function']}, iterations: {kdf_params['iterations']}")
    print(f"  Deriving key...", end=' ', flush=True)

    vault_data, key, kdf_params = create_new_vault(vault_path, master_pw, kdf_params)
    log_event(vault_data, 'VAULT_INIT', details='New vault created')

    # Save again to persist the audit event
    save_vault(vault_path, vault_data, key, kdf_params)

    print(colored("done.", Colors.GREEN))
    print()
    print(colored(f"✓ Vault created: {vault_path}", Colors.GREEN))
    print(colored("  Keep your master password safe — it cannot be recovered!", Colors.YELLOW))

    # Wipe key
    key = b'\x00' * len(key)
    del key
    master_pw = ''  # best-effort


def cmd_unlock(args, config: dict):
    """Unlock vault and start interactive session."""
    vault_path = args.vault_file or config.get('vault_file', 'vault.enc')

    if not os.path.exists(vault_path):
        print(colored(f"✗ Vault file not found: {vault_path}", Colors.RED))
        print(f"  Run 'ciphervault init' to create a new vault.")
        return

    master_pw = getpass.getpass("  Enter master password: ")
    print("  Decrypting vault...", end=' ', flush=True)

    try:
        vault_data, key, kdf_params = load_vault(vault_path, master_pw)
    except TamperDetectedError:
        print(colored("\n✗ TAMPER DETECTED or wrong password!", Colors.RED))
        print(colored("  The vault file may have been modified by an attacker.", Colors.RED))
        # Log failure attempt (we can't save it to the vault since we can't decrypt)
        return
    except IntegrityError as e:
        print(colored(f"\n✗ INTEGRITY ERROR: {e}", Colors.RED))
        print(colored("  The vault data may have been corrupted or rolled back.", Colors.RED))
        return
    except RollbackDetectedError as e:
        print(colored(f"\n⚠ ROLLBACK DETECTED: {e}", Colors.YELLOW))
        print(colored("  The vault file may have been replaced with an older version.", Colors.YELLOW))
        resp = input("  Continue anyway? (yes/NO): ").strip().lower()
        if resp != 'yes':
            return
        # Re-load without the rollback check
        vault_data, key, kdf_params = load_vault(vault_path, master_pw)
    except Exception as e:
        print(colored(f"\n✗ Failed to unlock vault: {e}", Colors.RED))
        return

    master_pw = ''  # best-effort wipe

    print(colored("done.", Colors.GREEN))
    log_event(vault_data, 'UNLOCK_SUCCESS')

    entry_count = len(vault_data.entries)
    print(colored(f"  ✓ Vault unlocked. {entry_count} entries loaded.", Colors.GREEN))
    print()

    session = Session(vault_data, key, kdf_params, vault_path, config)

    # Save to persist the unlock event
    session.save()

    # Register signal handler for clean exit
    original_sigint = signal.getsignal(signal.SIGINT)

    def handle_sigint(signum, frame):
        print(colored("\n\n  ◆ Session locked. Goodbye!", Colors.CYAN))
        session.lock()
        signal.signal(signal.SIGINT, original_sigint)
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_sigint)

    # Interactive session loop
    _interactive_loop(session, config)


def _interactive_loop(session: Session, config: dict):
    """Run the interactive command loop."""
    timeout_mins = session.timeout // 60

    print(colored(f"  Session active (auto-lock after {timeout_mins} min idle).", Colors.DIM))
    print(colored("  Type 'help' for commands, 'lock' to exit.", Colors.DIM))
    print()

    while True:
        if session.is_expired():
            print(colored("\n  ⏰ Session expired due to inactivity. Locking vault.", Colors.YELLOW))
            session.lock()
            return

        try:
            prompt = colored("ciphervault", Colors.CYAN) + colored(" ❯ ", Colors.MAGENTA)
            raw = input(prompt).strip()
        except EOFError:
            print(colored("\n  ◆ Session locked. Goodbye!", Colors.CYAN))
            session.lock()
            return

        if not raw:
            continue

        session.touch()
        parts = raw.split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1] if len(parts) > 1 else ''

        if cmd in ('lock', 'exit', 'quit', 'q'):
            print(colored("  ◆ Session locked. Goodbye!", Colors.CYAN))
            session.lock()
            return
        elif cmd == 'help':
            _show_help()
        elif cmd == 'add':
            _session_add(session, config)
        elif cmd == 'get':
            _session_get(session, arg)
        elif cmd == 'search':
            _session_search(session, arg)
        elif cmd == 'list' or cmd == 'ls':
            _session_list(session)
        elif cmd == 'update':
            _session_update(session, arg)
        elif cmd == 'delete' or cmd == 'rm':
            _session_delete(session, arg)
        elif cmd == 'health':
            _session_health(session, config)
        elif cmd == 'log':
            _session_log(session, arg)
        elif cmd == 'generate' or cmd == 'gen':
            _session_generate(config, arg)
        else:
            print(colored(f"  Unknown command: {cmd}. Type 'help' for commands.", Colors.YELLOW))


def _show_help():
    """Display help for interactive session commands."""
    print(f"""
  {Colors.BOLD}Available Commands:{Colors.RESET}

  {colored('add', Colors.CYAN)}                 Add a new password entry
  {colored('get', Colors.CYAN)} <key>           Retrieve an entry (copies password to clipboard)
  {colored('search', Colors.CYAN)} <query>      Search entries by service, username, or tag
  {colored('list', Colors.CYAN)} / {colored('ls', Colors.CYAN)}           List all entries
  {colored('update', Colors.CYAN)} <key>        Update an existing entry
  {colored('delete', Colors.CYAN)} / {colored('rm', Colors.CYAN)} <key>  Delete an entry
  {colored('health', Colors.CYAN)}              Run password health report
  {colored('log', Colors.CYAN)} [filter]        View audit log (filter: event type)
  {colored('generate', Colors.CYAN)} / {colored('gen', Colors.CYAN)} [N] Generate a random password
  {colored('lock', Colors.CYAN)} / {colored('exit', Colors.CYAN)}       Lock vault and exit session
  {colored('help', Colors.CYAN)}                Show this help
""")


def _session_add(session: Session, config: dict):
    """Add a new entry interactively."""
    print(colored("  ── Add New Entry ──", Colors.CYAN))

    service = input("  Service (e.g., gmail.com): ").strip()
    if not service:
        print(colored("  ✗ Service name is required.", Colors.RED))
        return

    username = input("  Username: ").strip()
    if not username:
        print(colored("  ✗ Username is required.", Colors.RED))
        return

    # Password: manual or auto-generate
    pw_choice = input("  Generate password? (Y/n): ").strip().lower()
    if pw_choice in ('', 'y', 'yes'):
        policy = config.get('password_policy', {})
        length = policy.get('default_length', 20)
        password = generate_password(
            length=length,
            uppercase=policy.get('require_uppercase', True),
            lowercase=policy.get('require_lowercase', True),
            digits=policy.get('require_digits', True),
            symbols=policy.get('require_symbols', True),
        )
        print(colored(f"  Generated: {password}", Colors.GREEN))
    else:
        password = getpass.getpass("  Password: ")
        if not password:
            print(colored("  ✗ Password is required.", Colors.RED))
            return

    url = input("  URL (optional): ").strip()
    notes = input("  Notes (optional): ").strip()
    tags_raw = input("  Tags (comma-separated, e.g., critical,financial): ").strip()
    tags = [t.strip().lower() for t in tags_raw.split(',') if t.strip()] if tags_raw else []

    try:
        entry = add_entry(
            session.vault_data, service=service, username=username,
            password=password, url=url, notes=notes, tags=tags,
        )
        log_event(session.vault_data, 'ADD_ENTRY', entry_key=f"{service}@{username}",
                   details=f"Added entry for {service}")
        session.save()
        print(colored(f"  ✓ Entry added: {service}@{username}", Colors.GREEN))
    except DuplicateEntryError:
        print(colored(f"  ✗ Entry already exists for {service}@{username}", Colors.RED))
        print(f"    Use 'update {service}@{username}' to modify it.")


def _session_get(session: Session, key: str):
    """Retrieve and display an entry."""
    if not key:
        key = input("  Entry key or service name: ").strip()
    if not key:
        print(colored("  ✗ Please specify an entry key or service name.", Colors.RED))
        return

    entry = get_entry(session.vault_data, key)
    if not entry:
        print(colored(f"  ✗ Entry not found: {key}", Colors.RED))
        return

    log_event(session.vault_data, 'GET_ENTRY', entry_key=f"{entry.service}@{entry.username}")
    session.save()

    print()
    print(f"  {Colors.BOLD}Service:{Colors.RESET}      {entry.service}")
    print(f"  {Colors.BOLD}Username:{Colors.RESET}     {entry.username}")
    print(f"  {Colors.BOLD}Password:{Colors.RESET}     {colored(entry.password, Colors.GREEN)}")
    if entry.url:
        print(f"  {Colors.BOLD}URL:{Colors.RESET}          {entry.url}")
    if entry.notes:
        print(f"  {Colors.BOLD}Notes:{Colors.RESET}        {entry.notes}")
    if entry.tags:
        tags_str = ', '.join(colored(t, Colors.MAGENTA) for t in entry.tags)
        print(f"  {Colors.BOLD}Tags:{Colors.RESET}         {tags_str}")
    print(f"  {Colors.DIM}Created:      {entry.created_at}{Colors.RESET}")
    print(f"  {Colors.DIM}Updated:      {entry.updated_at}{Colors.RESET}")
    print(f"  {Colors.DIM}Last rotated: {entry.last_rotated}{Colors.RESET}")
    print()

    # Attempt clipboard copy
    try:
        import pyperclip
        pyperclip.copy(entry.password)
        print(colored("  📋 Password copied to clipboard.", Colors.GREEN))
    except (ImportError, Exception):
        pass  # Clipboard not available — silently skip


def _session_search(session: Session, query: str):
    """Search entries by query."""
    if not query:
        query = input("  Search query: ").strip()
    if not query:
        print(colored("  ✗ Please enter a search query.", Colors.RED))
        return

    results = search_entries(session.vault_data, query)
    log_event(session.vault_data, 'SEARCH_ENTRIES',
              details=f"Searched for '{query}', {len(results)} results")
    session.save()

    if not results:
        print(colored(f"  No entries matching '{query}'.", Colors.YELLOW))
        return

    print(colored(f"\n  Found {len(results)} result(s):\n", Colors.GREEN))
    _print_entry_table(results)


def _session_list(session: Session):
    """List all entries."""
    entries = list_entries(session.vault_data)
    if not entries:
        print(colored("  Vault is empty.", Colors.YELLOW))
        return

    print(colored(f"\n  {len(entries)} entries in vault:\n", Colors.CYAN))
    _print_entry_table(entries)


def _print_entry_table(entries: list):
    """Print entries as a formatted table."""
    # Header
    print(f"  {'KEY':<35} {'SERVICE':<20} {'USERNAME':<20} {'TAGS':<25} {'ROTATED':<12}")
    print(f"  {'─' * 35} {'─' * 20} {'─' * 20} {'─' * 25} {'─' * 12}")

    for entry in entries:
        key = f"{entry.service}@{entry.username}"
        if len(key) > 33:
            key = key[:30] + '...'
        tags = ', '.join(entry.tags[:3]) if entry.tags else '—'
        if len(tags) > 23:
            tags = tags[:20] + '...'
        rotated = entry.last_rotated[:10] if entry.last_rotated else '—'
        print(f"  {key:<35} {entry.service:<20} {entry.username:<20} {tags:<25} {rotated:<12}")
    print()


def _session_update(session: Session, key: str):
    """Update an existing entry."""
    if not key:
        key = input("  Entry key or service name: ").strip()
    if not key:
        print(colored("  ✗ Please specify an entry key.", Colors.RED))
        return

    entry = get_entry(session.vault_data, key)
    if not entry:
        print(colored(f"  ✗ Entry not found: {key}", Colors.RED))
        return

    actual_key = f"{entry.service}@{entry.username}"
    print(colored(f"  ── Updating: {actual_key} ──", Colors.CYAN))
    print(colored("  Press Enter to keep current value.\n", Colors.DIM))

    updates = {}

    new_service = input(f"  Service [{entry.service}]: ").strip()
    if new_service and new_service != entry.service:
        updates['service'] = new_service

    new_username = input(f"  Username [{entry.username}]: ").strip()
    if new_username and new_username != entry.username:
        updates['username'] = new_username

    pw_choice = input("  Rotate password? (y/N): ").strip().lower()
    if pw_choice in ('y', 'yes'):
        gen_choice = input("  Generate new password? (Y/n): ").strip().lower()
        if gen_choice in ('', 'y', 'yes'):
            policy = session.config.get('password_policy', {})
            new_pw = generate_password(length=policy.get('default_length', 20))
            print(colored(f"  Generated: {new_pw}", Colors.GREEN))
            updates['password'] = new_pw
        else:
            new_pw = getpass.getpass("  New password: ")
            if new_pw:
                updates['password'] = new_pw

    new_url = input(f"  URL [{entry.url or '—'}]: ").strip()
    if new_url:
        updates['url'] = new_url

    new_notes = input(f"  Notes [{entry.notes or '—'}]: ").strip()
    if new_notes:
        updates['notes'] = new_notes

    new_tags = input(f"  Tags [{', '.join(entry.tags) or '—'}]: ").strip()
    if new_tags:
        updates['tags'] = [t.strip().lower() for t in new_tags.split(',') if t.strip()]

    if not updates:
        print(colored("  No changes made.", Colors.YELLOW))
        return

    try:
        updated = update_entry(session.vault_data, actual_key, **updates)
        log_event(session.vault_data, 'UPDATE_ENTRY', entry_key=actual_key,
                   details=f"Updated fields: {', '.join(updates.keys())}")
        session.save()
        print(colored(f"  ✓ Entry updated: {updated.service}@{updated.username}", Colors.GREEN))
    except EntryNotFoundError:
        print(colored(f"  ✗ Entry not found: {key}", Colors.RED))


def _session_delete(session: Session, key: str):
    """Delete an entry with confirmation."""
    if not key:
        key = input("  Entry key or service name: ").strip()
    if not key:
        print(colored("  ✗ Please specify an entry key.", Colors.RED))
        return

    entry = get_entry(session.vault_data, key)
    if not entry:
        print(colored(f"  ✗ Entry not found: {key}", Colors.RED))
        return

    actual_key = f"{entry.service}@{entry.username}"
    confirm = input(colored(
        f"  ⚠ Delete {actual_key}? This cannot be undone. (yes/NO): ", Colors.YELLOW,
    )).strip().lower()

    if confirm != 'yes':
        print("  Cancelled.")
        return

    try:
        deleted = delete_entry(session.vault_data, actual_key)
        log_event(session.vault_data, 'DELETE_ENTRY', entry_key=actual_key,
                   details=f"Deleted entry for {deleted.service}")
        session.save()
        print(colored(f"  ✓ Entry deleted: {actual_key}", Colors.GREEN))
    except EntryNotFoundError:
        print(colored(f"  ✗ Entry not found: {key}", Colors.RED))


def _session_health(session: Session, config: dict):
    """Run and display password health report."""
    health_config = config.get('health', {})
    report = generate_report(
        session.vault_data,
        min_length=health_config.get('min_password_length', 16),
        max_age_days=health_config.get('max_age_days', 90),
    )
    log_event(session.vault_data, 'HEALTH_REPORT_RUN',
              details=f"Total: {report['summary']['total_entries']}, "
                      f"Issues: {report['summary']['reused_count'] + report['summary']['weak_count'] + report['summary']['stale_count']}")
    session.save()
    print(format_report(report))


def _session_log(session: Session, filter_arg: str):
    """Display audit log events."""
    kwargs = {}
    if filter_arg:
        # Check if it's an event type
        filter_upper = filter_arg.strip().upper()
        valid_types = {
            'UNLOCK_SUCCESS', 'UNLOCK_FAILURE', 'ADD_ENTRY', 'GET_ENTRY',
            'UPDATE_ENTRY', 'DELETE_ENTRY', 'HEALTH_REPORT_RUN', 'VAULT_INIT',
            'SEARCH_ENTRIES',
        }
        if filter_upper in valid_types:
            kwargs['event_type'] = filter_upper
        else:
            # Try as a limit count
            try:
                kwargs['limit'] = int(filter_arg)
            except ValueError:
                print(colored(f"  Unknown filter: {filter_arg}", Colors.YELLOW))
                print(f"  Use an event type ({', '.join(sorted(valid_types))}) or a number.")
                return

    events = get_events(session.vault_data, **kwargs)
    if not events:
        print(colored("  No audit events found.", Colors.YELLOW))
        return

    print(colored(f"\n  ── Audit Log ({len(events)} events) ──\n", Colors.CYAN))
    for event in events:
        print(f"  {format_event(event)}")
    print()


def _session_generate(config: dict, arg: str):
    """Generate a random password."""
    policy = config.get('password_policy', {})
    try:
        length = int(arg) if arg else policy.get('default_length', 20)
    except ValueError:
        length = policy.get('default_length', 20)

    password = generate_password(
        length=length,
        uppercase=policy.get('require_uppercase', True),
        lowercase=policy.get('require_lowercase', True),
        digits=policy.get('require_digits', True),
        symbols=policy.get('require_symbols', True),
    )
    print(colored(f"  Generated ({length} chars): {password}", Colors.GREEN))

    try:
        import pyperclip
        pyperclip.copy(password)
        print(colored("  📋 Copied to clipboard.", Colors.GREEN))
    except (ImportError, Exception):
        pass


def cmd_benchmark(args, config: dict):
    """Benchmark KDF iterations to help users tune parameters."""
    print(colored("  ── KDF Benchmark ──", Colors.CYAN))
    print(colored("  Testing PBKDF2-HMAC-SHA256 iteration counts...\n", Colors.DIM))

    iteration_counts = [100_000, 200_000, 400_000, 600_000, 800_000, 1_000_000]
    results = benchmark_kdf(iteration_counts)

    print(f"  {'Iterations':<15} {'Time (ms)':<15} {'Rating'}")
    print(f"  {'─' * 15} {'─' * 15} {'─' * 20}")

    for iters, elapsed_ms in results.items():
        if elapsed_ms < 100:
            rating = colored("TOO FAST ✗", Colors.RED)
        elif elapsed_ms < 300:
            rating = colored("Acceptable", Colors.YELLOW)
        elif elapsed_ms < 1000:
            rating = colored("Good ✓", Colors.GREEN)
        else:
            rating = colored("Strong ✓✓", Colors.GREEN)
        print(f"  {iters:<15,} {elapsed_ms:<15.0f} {rating}")

    print(f"\n  {Colors.DIM}Target: 300-1000ms for interactive use.{Colors.RESET}")
    print(f"  {Colors.DIM}Update config.json → kdf.iterations with your chosen value.{Colors.RESET}")


# ── Argument parser ────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog='ciphervault',
        description='CipherVault — Local-Only Password Manager',
    )
    parser.add_argument(
        '--vault-file', '-f',
        help='Path to vault file (default: from config.json)',
    )

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # init
    subparsers.add_parser('init', help='Create a new encrypted vault')

    # unlock
    subparsers.add_parser('unlock', help='Unlock vault and start interactive session')

    # benchmark
    subparsers.add_parser('benchmark', help='Benchmark KDF iteration speeds')

    # generate (non-interactive)
    gen_parser = subparsers.add_parser('generate', help='Generate a random password')
    gen_parser.add_argument('length', nargs='?', type=int, help='Password length')

    return parser


# ── Main entry point ───────────────────────────────────────────────

def main():
    """Main entry point for CipherVault CLI."""
    print(BANNER)

    parser = build_parser()
    args = parser.parse_args()
    config = load_config()

    if not args.command:
        parser.print_help()
        return

    try:
        if args.command == 'init':
            cmd_init(args, config)
        elif args.command == 'unlock':
            cmd_unlock(args, config)
        elif args.command == 'benchmark':
            cmd_benchmark(args, config)
        elif args.command == 'generate':
            length = args.length or config.get('password_policy', {}).get('default_length', 20)
            _session_generate(config, str(length))
        else:
            parser.print_help()
    except KeyboardInterrupt:
        print(colored("\n\n  ◆ Interrupted. Goodbye!", Colors.CYAN))
        sys.exit(0)


if __name__ == '__main__':
    main()
