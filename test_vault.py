"""Automated tests for the Secure Document Vault.

Run from the project folder:  python test_vault.py

Uses a temporary data folder, so real accounts and documents are never touched.
Typed answers (usernames, passwords, menu choices) are simulated.
"""

import builtins
import shutil
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime

import storage
import certificates
import auth
import crypto
import transfers

results = []
answers = []


def fake_input(prompt=""):
    """Return the next simulated answer instead of waiting for the keyboard."""
    return answers.pop(0)


def check(name, condition):
    results.append(condition)
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")


def use_temp_data_dir(folder):
    data = Path(folder) / "data"
    storage.DATA_DIR = data
    storage.USERS_FILE = data / "users.json"
    storage.DOCUMENTS_DIR = data / "documents"
    storage.TRANSFERS_DIR = data / "transfers"
    certificates.CA_DIR = data / "ca"
    certificates.CA_KEY_FILE = data / "ca" / "root_ca_key.pem"
    certificates.CA_CERT_FILE = data / "ca" / "root_ca_cert.pem"
    certificates.CERTS_DIR = data / "certificates"


def register(username, password, rsa_password, ca_password):
    answers.extend([username, password, rsa_password, ca_password])
    auth.register()


def login(username, password):
    answers.extend([username, password])
    return auth.login()


def unlock_key(username, purpose, rsa_password):
    answers.append(rsa_password)
    return auth.unlock_rsa_private_key(username, purpose)


def receive_into(session, folder, rsa_password="bob-rsa-pw"):
    """Receive the first document in the inbox and save it into folder."""
    folder.mkdir(parents=True, exist_ok=True)
    answers.extend(["1", rsa_password, str(folder)])
    transfers.receive_document(session)
    return folder / "contract.txt"


def main():
    builtins.input = fake_input
    auth.getpass = fake_input
    certificates.getpass = fake_input

    tmp = Path(tempfile.mkdtemp())
    use_temp_data_dir(tmp)
    original = b"Contract between Alice and Bob. Total: 1000 EUR."

    try:
        # --- Registration and Mini-PKI ---
        register("Alice", "alice-pw", "alice-rsa-pw", "ca-pw")  # first registration creates Root CA
        register("Bob", "bob-pw", "bob-rsa-pw", "ca-pw")
        register("Eve", "eve-pw", "eve-rsa-pw", "WRONG")      # wrong CA password
        users = storage.load_users()
        check("Root CA created", certificates.CA_CERT_FILE.exists())
        check("Alice and Bob registered", "Alice" in users and "Bob" in users)
        check("Wrong Root CA password cancels registration", "Eve" not in users)
        check("Alice's signing certificate verifies",
              certificates.get_verified_public_key("Alice", "signing") is not None)
        check("Bob's encryption certificate verifies",
              certificates.get_verified_public_key("Bob", "encryption") is not None)

        alice = login("Alice", "alice-pw")
        bob = login("Bob", "bob-pw")
        check("Login works", alice is not None and bob is not None)
        check("RSA keys start locked on session",
              alice.signing_private_key is None and bob.encryption_private_key is None)
        check("Wrong password is rejected", login("Alice", "nope") is None)

        # --- Independent tests: RSA-PSS and RSA-OAEP ---
        alice_sign_key = unlock_key("Alice", "signing", "alice-rsa-pw")
        alice.signing_private_key = alice_sign_key
        signature = crypto.sign_document(alice, original)
        alice.signing_private_key = None
        alice_sign_pub = alice_sign_key.public_key()
        check("RSA-PSS signature verifies", crypto.verify_signature(original, signature, alice_sign_pub))
        check("RSA-PSS rejects a modified document",
              not crypto.verify_signature(original + b"!", signature, alice_sign_pub))

        bob_enc_key = unlock_key("Bob", "encryption", "bob-rsa-pw")
        alice_enc_key = unlock_key("Alice", "encryption", "alice-rsa-pw")
        key = b"k" * 32
        wrapped = crypto.encrypt_transfer_key(key, bob_enc_key.public_key())
        check("RSA-OAEP round trip", crypto.decrypt_transfer_key(wrapped, bob_enc_key) == key)
        try:
            crypto.decrypt_transfer_key(wrapped, alice_enc_key)
            wrong_key_rejected = False
        except ValueError:
            wrong_key_rejected = True
        check("RSA-OAEP rejects the wrong recipient's key", wrong_key_rejected)

        # --- Alice uploads and sends to Bob ---
        source = tmp / "contract.txt"
        source.write_bytes(original)
        answers.append(str(source))
        crypto.encrypt_document(alice)
        answers.extend(["1", "Bob", "alice-rsa-pw"])
        transfers.send_document(alice)

        package = storage.transfer_package_dir("Bob", "Alice", "contract.txt")
        check("Transfer package created", (package / "document.enc").exists())
        backup = tmp / "package_backup"
        shutil.copytree(package, backup)

        def restore():
            shutil.rmtree(package)
            shutil.copytree(backup, package)

        # --- Bob receives: happy path ---
        saved = receive_into(bob, tmp / "out_ok", "bob-rsa-pw")
        check("Bob receives the exact original document",
              saved.exists() and saved.read_bytes() == original)

        # --- Failure cases ---
        check("Wrong transfer password is rejected on receive",
              not receive_into(bob, tmp / "out_badpw", "wrong-rsa-pw").exists())
        restore()

        data = bytearray((package / "document.enc").read_bytes())
        data[-1] ^= 1
        (package / "document.enc").write_bytes(bytes(data))
        check("Modified ciphertext is rejected", not receive_into(bob, tmp / "out_tamper").exists())
        restore()

        sig = bytearray((package / "document.sig").read_bytes())
        sig[0] ^= 1
        (package / "document.sig").write_bytes(bytes(sig))
        check("Invalid signature is rejected", not receive_into(bob, tmp / "out_sig").exists())
        restore()

        # Certificate of another user (Bob's own) in place of Alice's
        (package / "signing_cert.pem").write_bytes(certificates.get_signing_certificate_pem("Bob"))
        check("Certificate of the wrong user is rejected", not receive_into(bob, tmp / "out_wronguser").exists())
        restore()

        # Self-made "Alice" certificate not issued by the Root CA
        fake_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Alice")])
        now = datetime.datetime.now(datetime.timezone.utc)
        fake_cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(fake_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(fake_key, hashes.SHA256())
        )
        (package / "signing_cert.pem").write_bytes(fake_cert.public_bytes(serialization.Encoding.PEM))
        check("Certificate not issued by the Root CA is rejected",
              not receive_into(bob, tmp / "out_fakeca").exists())
        restore()

        # Encryption certificate used where a signing certificate is required
        enc_cert_pem = certificates._certificate_path("Alice", "encryption").read_bytes()
        (package / "signing_cert.pem").write_bytes(enc_cert_pem)
        check("Certificate with the wrong key usage is rejected",
              not receive_into(bob, tmp / "out_usage").exists())
        restore()

        # Wrong recipient: Bob's package opened by someone else's key
        encrypted_key = (package / "encrypted_key.bin").read_bytes()
        try:
            crypto.decrypt_transfer_key(encrypted_key, alice_enc_key)
            other_rejected = False
        except ValueError:
            other_rejected = True
        check("Incorrect recipient cannot decrypt the transfer key", other_rejected)

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(results)
    print(f"\n{passed}/{len(results)} tests passed")
    sys.exit(0 if passed == len(results) else 1)

    

if __name__ == "__main__":
    main()
