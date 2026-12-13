"""Sending and receiving encrypted, signed documents."""
import os
import shutil

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from auth import unlock_rsa_private_key
from crypto import (sign_document, verify_signature, encrypt_transfer_key, decrypt_transfer_key)
from storage import (load_users, user_documents_dir, user_transfers_dir,transfer_package_dir)
from pathlib import Path
from cryptography.exceptions import InvalidSignature


def send_document(session):
    """Sign, encrypt and send a document to another user."""

    print("\n--- Send a document ---")
    # Load the sender's documents
    users = load_users()
    account = users.get(session.username)

    if account is None:
        print("Unable to access your account.")
        return
    documents = account.get("documents", [])

    if not documents:
        print("No documents available.")
        return
    # Display documents
    print("\n--- My documents ---")
    for index, filename in enumerate(documents, start=1):
        print(f"{index}. {filename}")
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

    # Select the recipient
    recipient = input("Send to username: ").strip()

    if recipient not in users:
        print("Recipient not found.")
        return
    if recipient == session.username:
        print("You cannot send a document to yourself.")
        return

    # Load and decrypt the sender's document
    encrypted_path = (
        user_documents_dir(session.username) / (filename + ".enc")
    )

    try:
        encrypted_data = encrypted_path.read_bytes()
    except OSError:
        print("Unable to read the selected document.")
        return

    if len(encrypted_data) < 28:
        print("The encrypted document is invalid or damaged.")
        return

    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]

    try:
        plaintext = AESGCM(session.data_key).decrypt(
            nonce, ciphertext, None
        )
    except InvalidTag:
        print("Unable to decrypt the selected document.")
        return

    # Get the recipient's verified RSA public key and the sender's signing certificate.
    try:
        from certificates import (
            get_verified_public_key,
            get_signing_certificate_pem
        )
    except ImportError:
        print("Certificate support is not available yet.")
        return

    try:
        recipient_public_key = get_verified_public_key(
            recipient, "encryption"
        )

        signing_cert_pem = get_signing_certificate_pem(
            session.username
        )
    except (ValueError, OSError):
        print("Unable to verify or retrieve the required certificates.")
        return

    # Unlock signing RSA private key with rsa password and sign the document
    try:
        signing_key = unlock_rsa_private_key(session.username, "signing")
    except ValueError as error: # incorrect rsa password entered
        print(str(error))
        return

    session.signing_private_key = signing_key
    signature = sign_document(session, plaintext)
    session.signing_private_key = None


    # Generate a new AES-256 key for this transfer
    transfer_key = os.urandom(32)
    transfer_nonce = os.urandom(12)

    # Encrypt the document using AES-GCM
    encrypted_document = AESGCM(transfer_key).encrypt(
        transfer_nonce, plaintext, None)

    # Encrypt the transfer key using Bob's certified RSA public key
    encrypted_key = encrypt_transfer_key(
        transfer_key, recipient_public_key)

    # Prepare the recipient's transfer directory
    package_dir = transfer_package_dir(
        recipient, session.username, filename)

    try:
        package_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        print("This document has already been sent to this recipient.")
        return
    except OSError:
        print("Unable to prepare the transfer.")
        return

    # Save the transfer package
    try:
        (package_dir / "document.enc").write_bytes(
            transfer_nonce + encrypted_document)
        (package_dir / "encrypted_key.bin").write_bytes(
            encrypted_key)
        (package_dir / "document.sig").write_bytes(
            signature)
        (package_dir / "signing_cert.pem").write_bytes(
            signing_cert_pem)

    except OSError:
        # Remove an incomplete transfer package
        shutil.rmtree(package_dir, ignore_errors=True)
        print("Unable to save the transfer.")
        return

    print(f"Document '{filename}' sent to {recipient} successfully!")





def receive_document(session):
    """Decrypt and verify a received document."""

    print("\n--- Received documents ---")

    # Find incoming transfers for the logged-in user
    inbox_dir = user_transfers_dir(session.username)

    if not inbox_dir.exists():
        print("No received documents.")
        return

    # Collect documents from all senders
    transfers = []

    for sender_dir in sorted(inbox_dir.iterdir()):
        if not sender_dir.is_dir() or sender_dir.is_symlink():
            continue

        for package_dir in sorted(sender_dir.iterdir()):
            if package_dir.is_dir() and not package_dir.is_symlink():
                transfers.append(
                    (sender_dir.name, package_dir.name, package_dir)
                )

    if not transfers:
        print("No received documents.")
        return

    # Display received documents
    for index, (sender, filename, _) in enumerate(transfers, start=1):
        print(f"{index}. {filename} — From {sender}")

    choice = input("Select a document number: ").strip()

    if not choice.isdigit() or not 1 <= int(choice) <= len(transfers):
        print("Invalid selection.")
        return

    sender, filename, package_dir = transfers[int(choice) - 1]

    # Read the transfer package
    try:
        encrypted_document = (
            package_dir / "document.enc"
        ).read_bytes()

        encrypted_key = (
            package_dir / "encrypted_key.bin"
        ).read_bytes()

        signature = (
            package_dir / "document.sig"
        ).read_bytes()

        certificate_pem = (
            package_dir / "signing_cert.pem"
        ).read_bytes()

    except OSError:
        print("Unable to read the received document.")
        return

    # Unlock encryption RSA private key with rsa password and decrypt the AES transfer key
    try:
        encryption_key = unlock_rsa_private_key(session.username, "encryption")
    except ValueError as error:  # incorrect rsa password entered
        print(str(error))
        return

    try:
        transfer_key = decrypt_transfer_key(
            encrypted_key,
            encryption_key
        )
    except (ValueError, TypeError):
        print("Unable to decrypt the received document.")
        return

    if len(transfer_key) != 32:
        print("Unable to decrypt the received document.")
        return

    # Extract the AES-GCM nonce and ciphertext
    if len(encrypted_document) < 28:
        print("The encrypted document is invalid or damaged.")
        return

    nonce = encrypted_document[:12]
    ciphertext = encrypted_document[12:]

    # Decrypt and authenticate the document
    try:
        plaintext = AESGCM(transfer_key).decrypt(
            nonce, ciphertext, None
        )
    except InvalidTag:
        print("Unable to decrypt the document. It may be damaged.")
        return

    # Verify Alice's signing certificate using the trusted Root CA
    # This function will be implemented later in certificates.py
    try:
        from certificates import verify_signing_certificate

        sender_public_key = verify_signing_certificate(
            certificate_pem,
            expected_username=sender
        )

    except ImportError:
        print("Certificate support is not available yet.")
        return
    except (ValueError, OSError, InvalidSignature, NotImplementedError):
        print("Unable to verify the sender's certificate.")
        return

    # Verify the sender's RSA-PSS signature
    if not verify_signature(plaintext, signature, sender_public_key):
        print("Invalid document signature.")
        return

    print("\nCertificate verified successfully.")
    print("Document signature verified successfully.")

    # Ask where to save the decrypted document
    save_path = input(
        "Save to (directory or full/relative output file path): "
    ).strip().strip('"')

    if not save_path:
        print("No destination selected.")
        return

    output_path = Path(save_path).expanduser()

    if output_path.is_dir():
        output_path = output_path / filename

    # Save the verified document without overwriting existing files
    try:
        with output_path.open("xb") as file:
            file.write(plaintext)

    except FileExistsError:
        print("A file with this name already exists.")
        return
    except OSError:
        print("Unable to save the document.")
        return

    print(f"Document '{filename}' received successfully!")
    print(f"Saved to: {output_path}")
