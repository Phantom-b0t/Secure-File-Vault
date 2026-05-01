# Secure File Vault (AES-256-GCM)

A professional-grade Python utility for secure file and directory encryption featuring authenticated encryption and anti-forensic sanitization.

## Key Features
- **AES-256-GCM:** Uses Galois/Counter Mode for both confidentiality and authenticity.
- **Argparse CLI:** Professional command-line interface for seamless interaction.
- **Secure Shredding:** Implements multi-pass random data overwriting before deletion.
- **PBKDF2 Derivation:** 200,000 iterations of SHA-256 for robust key security.
- **Memory Safety:** Uses `getpass` for secure password handling.

## Installation
```bash
pip install cryptography
Usage
Encrypt a file or folder:

Bash
python Secure_vault.py -e <filename/foldername>
Decrypt a vault:

Bash
python Secure_vault.py -d <filename.vault/foldername>
