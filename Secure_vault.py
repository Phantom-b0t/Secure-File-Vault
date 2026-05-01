import os
import argparse
import getpass
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

CHUNK_SIZE = 64 * 1024  # 64KB chunks


class SecureVault:
    def __init__(self, password):
        self.password = password.encode()
        self.salt_size = 16
        self.nonce_size = 12  # recommended for GCM

    def _derive_key(self, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=200000,
        )
        return kdf.derive(self.password)

    def _shred_file(self, filepath, passes=3):
        """Basic overwrite (not guaranteed on SSDs)"""
        try:
            if os.path.isfile(filepath):
                length = os.path.getsize(filepath)
                with open(filepath, "r+b") as f:
                    for _ in range(passes):
                        f.seek(0)
                        f.write(os.urandom(length))
                os.remove(filepath)
        except Exception as e:
            print(f"[!] Shred error: {e}")

    def encrypt_file(self, filepath):
        try:
            salt = os.urandom(self.salt_size)
            key = self._derive_key(salt)
            aesgcm = AESGCM(key)
            nonce = os.urandom(self.nonce_size)

            vault_path = filepath + ".vault"

            with open(filepath, "rb") as infile, open(vault_path, "wb") as outfile:
                outfile.write(salt + nonce)

                while True:
                    chunk = infile.read(CHUNK_SIZE)
                    if not chunk:
                        break

                    encrypted = aesgcm.encrypt(nonce, chunk, None)
                    outfile.write(len(encrypted).to_bytes(4, "big"))
                    outfile.write(encrypted)

            print(f"[✓] Encrypted: {vault_path}")
            self._shred_file(filepath)

        except Exception as e:
            print(f"[!] Encryption failed: {e}")

    def decrypt_file(self, filepath):
        try:
            with open(filepath, "rb") as infile:
                salt = infile.read(self.salt_size)
                nonce = infile.read(self.nonce_size)

                key = self._derive_key(salt)
                aesgcm = AESGCM(key)

                output_file = filepath.replace(".vault", "")

                with open(output_file, "wb") as outfile:
                    while True:
                        size_bytes = infile.read(4)
                        if not size_bytes:
                            break

                        chunk_size = int.from_bytes(size_bytes, "big")
                        encrypted_chunk = infile.read(chunk_size)

                        decrypted = aesgcm.decrypt(nonce, encrypted_chunk, None)
                        outfile.write(decrypted)

            print(f"[✓] Decrypted: {output_file}")
            os.remove(filepath)

        except Exception as e:
            print(f"[!] Decryption failed: {e}")

    def process_path(self, path, mode="encrypt"):
        if os.path.isfile(path):
            if mode == "encrypt":
                self.encrypt_file(path)
            else:
                self.decrypt_file(path)

        elif os.path.isdir(path):
            for root, _, files in os.walk(path):
                for file in files:
                    full_path = os.path.join(root, file)

                    if mode == "encrypt" and not file.endswith(".vault"):
                        self.encrypt_file(full_path)

                    elif mode == "decrypt" and file.endswith(".vault"):
                        self.decrypt_file(full_path)
        else:
            print("[!] Invalid path")


def main():
    parser = argparse.ArgumentParser(description="Secure File Vault (AES-GCM)")
    parser.add_argument("-e", "--encrypt", help="File/Folder to encrypt")
    parser.add_argument("-d", "--decrypt", help="File/Folder to decrypt")

    args = parser.parse_args()

    if not args.encrypt and not args.decrypt:
        parser.print_help()
        return

    password = getpass.getpass("Enter password: ")
    vault = SecureVault(password)

    if args.encrypt:
        vault.process_path(args.encrypt, "encrypt")
    elif args.decrypt:
        vault.process_path(args.decrypt, "decrypt")


if __name__ == "__main__":
    main()