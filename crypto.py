"""Cryptography feature placeholders.

The functions in this file are intentionally stubs for the first draft.
Implement and test the cryptographic operations here, not in the menu code.
"""

import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from storage import load_users, save_users, user_documents_dir
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature
def encrypt_document(session):
    print("\n--- Upload and encrypt a document ---")

    file_path = input("Path to the document (relative or full file path): ").strip().strip('"')

    if not file_path:
        print("No file selected.")
        return

    source = Path(file_path)

    if not source.is_file():
        print("File not found.")
        return
    # Load the user's account
    users = load_users()
    account = users.get(session.username)
    if account is None:
        print("Unable to access your account. Please log in again.")
        return
    documents = account.get("documents")
    if not isinstance(documents, list):
        print("Unable to save the document.")
        return

    filename = source.name
    if filename in documents:
        print("A document with this name already exists.")
        return

    # Read the original document
    try:
        plaintext = source.read_bytes()
    except OSError:
        print("Unable to read the selected document.")
        return

    # Encrypt with the user's AES-256 key
    try:
        nonce = os.urandom(12)
        aesgcm = AESGCM(session.data_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    except (TypeError, ValueError, OverflowError):
        print("Unable to encrypt the document.")
        return

    # Prepare the encrypted file path
    output_dir = user_documents_dir(session.username)
    output_path = output_dir / (filename + ".enc")

    file_created = False

    try:
        output_dir.mkdir(parents=True, exist_ok=True)

        # Save nonce + ciphertext + authentication tag
        with output_path.open("xb") as file:
            file_created = True
            file.write(nonce + ciphertext)

        # Register the document in users.json
        documents.append(filename)
        save_users(users)

    except FileExistsError:
        print("A document with this name already exists.")
        return

    except OSError:
        # Remove the new file if saving fails
        if file_created:
            try:
                output_path.unlink()
            except OSError:
                pass

        print("Unable to save the document.")
        return

    print(f"Document '{filename}' encrypted successfully!")



def decrypt_document(session):
    print("\n--- Download and decrypt a document ---")

    # Load the user's document list
    users = load_users()
    account = users.get(session.username)

    if account is None:
        print("Unable to access your account. Please log in again.")
        return

    documents = account.get("documents", [])

    if not isinstance(documents, list):
        print("Unable to access your documents.")
        return

    if not documents:
        print("No documents available.")
        return

    # Display available documents
    print("\n--- My documents ---")
    for index, filename in enumerate(documents, start=1):
        print(f"{index}. {filename}")

    # Let the user select a document
    choice = input("Select a document number: ").strip()

    if not choice.isdigit() or not 1 <= int(choice) <= len(documents):
        print("Invalid selection.")
        return

    filename = documents[int(choice) - 1]

    if (
        not isinstance(filename, str)
        or not filename
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
    ):
        print("Unable to access the selected document.")
        return

    # Find the encrypted file
    encrypted_path = (
        user_documents_dir(session.username) / (filename + ".enc")
    )

    try:
        encrypted_data = encrypted_path.read_bytes()
    except OSError:
        print("Unable to read the selected document.")
        return

    # Extract the nonce and ciphertext
    if len(encrypted_data) < 28:
        print("The encrypted document is invalid or damaged.")
        return

    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]

    # Decrypt and verify the authentication tag
    try:
        aesgcm = AESGCM(session.data_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    except InvalidTag:
        print("Unable to decrypt the document. It may be damaged.")
        return

    except (TypeError, ValueError):
        print("Unable to decrypt the document.")
        return

    # Let the user choose where to save the decrypted file
    save_path = input(
        "Save to (directory or full/relative output file path): "
    ).strip().strip('"')

    if not save_path:
        print("No destination selected.")
        return

    output_path = Path(save_path).expanduser()

    if output_path.is_dir():
        output_path = output_path / filename

    # Save the recovered document without overwriting existing files
    try:
        with output_path.open("xb") as file:
            file.write(plaintext)

    except FileExistsError:
        print("A file with this name already exists.")
        return

    except OSError:
        print("Unable to save the decrypted document.")
        return

    print(f"Document '{filename}' decrypted successfully!")
    print(f"Saved to: {output_path}")



def sign_document(session, document_bytes):
    """Sign document bytes using the user's RSA signing private key."""

    signature = session.signing_private_key.sign(
        document_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature



def verify_signature(document_bytes, signature, public_key):
    """Verify an RSA-PSS signature using the signer's public key."""

    try:
        public_key.verify(
            signature,
            document_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True

    except InvalidSignature:
        return False


def encrypt_transfer_key(transfer_key, public_key):
    """Encrypt the AES transfer key with the recipient RSA public key (RSA-OAEP)."""

    encrypted_key = public_key.encrypt(
        transfer_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return encrypted_key


def decrypt_transfer_key(encrypted_key, private_key):
    """Decrypt the AES transfer key with the recipient RSA private key (RSA-OAEP)."""

    transfer_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return transfer_key
