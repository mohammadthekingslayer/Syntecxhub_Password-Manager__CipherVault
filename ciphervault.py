#!/usr/bin/env python3
"""
CipherVault — Local-Only Password Manager

Entry point. Run with:
    python ciphervault.py init          # Create new vault
    python ciphervault.py unlock        # Unlock and start session
    python ciphervault.py benchmark     # Test KDF speeds
    python ciphervault.py generate [N]  # Generate random password

See README.md for full documentation.
"""

import sys
import os

# Ensure the project root is on the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cli.commands import main

if __name__ == '__main__':
    main()
