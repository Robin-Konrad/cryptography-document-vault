# Secure Document Vault

A menu-based Python application for securely storing, signing, and exchanging encrypted documents between registered users.

## 1. Implemented Features

### User Authentication and Key Management (`auth.py`)

- User registration and login using PBKDF2-HMAC-SHA256.
- User information is stored in `data/users.json`.
- Two separate passwords are used: a login password and a transfer password (must be different from the login password) for RSA private keys when sending and receiving documents.
- Each user has a random AES-256 data key for encrypting personal documents.
- The data key is encrypted using AES-GCM with a Key Encryption Key (KEK), derived from the user's password using PBKDF2 and a separate salt.
- During registration, two independent 3072-bit RSA key pairs are generated:
  - **Signing RSA pair:** for digital signatures (RSA-PSS).
  - **Encryption RSA pair:** for asymmetric encryption (RSA-OAEP).
- Both RSA private keys are serialized using PEM/PKCS8 and encrypted with `BestAvailableEncryption(rsa_KEK)`, where `rsa_KEK` is derived from the transfer password using PBKDF2 and its own salt.
- During login, the KEK is re-derived, the AES data key is decrypted, and the key and username is loaded into `UserSession` while RSA private keys stay locked until unlocked on demand with the transfers password and cleared after use.

**Design decision:** We use separate passwords and KEKs for the personal vault data key and the RSA transfer keys so compromising one credential does not expose both, while keeping two separate RSA key pairs per user.

### Document Encryption (`crypto.py`)

- Upload and encrypt documents using AES-256-GCM.
- Decrypt documents and verify their authentication tags.
- Store encrypted files under `data/documents/<username>/`.
- Store original document names in the user's `documents` list in `users.json`.
- Each `.enc` file contains the 12-byte nonce followed by the ciphertext and authentication tag.

Document encryption and decryption have been tested successfully.

### Digital Signatures and Asymmetric Encryption (`crypto.py`)

The following functions have been implemented:

- `sign_document()` — creates an RSA-PSS signature using SHA-256, MGF1(SHA-256), and PSS.MAX_LENGTH.
- `verify_signature()` — verifies an RSA-PSS signature.
- `encrypt_transfer_key()` — encrypts an AES transfer key using RSA-OAEP with SHA-256.
- `decrypt_transfer_key()` — decrypts the transfer AES key using the recipient's RSA private key.

These functions are used internally by the document transfer workflow rather than being separate menu options.

These functions are covered by the automated tests in `test_vault.py`.

## 2. Document Transfers (`transfers.py`)

We added a document-sharing workflow to integrate digital signatures, asymmetric encryption, authenticated encryption, and Mini-PKI.

Each user has an inbox under `data/transfers/`.

### Directory Structure

data/
├── users.json
├── documents/
│   ├── Alice/
│   └── Bob/
└── transfers/
    ├── Alice/
    └── Bob/
        └── Alice/
            └── contract.pdf/
                ├── document.enc
                ├── encrypted_key.bin
                ├── document.sig
                └── signing_cert.pem

### Sending a Document (`send_document`)

When Alice sends a document to Bob:

1. Alice selects a document and specifies Bob as the recipient.
2. The application decrypts Alice's document using her AES data key.
3. Bob's encryption certificate is retrieved and verified through Mini-PKI.
4. The document is automatically signed using Alice's RSA signing private key (unlocked on demand with the transfer password and cleared after use).
5. A new random AES-256 key and nonce are generated for this transfer.
6. The document is encrypted with AES-GCM using the transfer key.
7. The transfer key is encrypted using RSA-OAEP with Bob's certified encryption public key.
8. The encrypted document, encrypted transfer key, signature, and Alice's signing certificate are saved in Bob's transfers folder.

**Important:** Alice's personal AES data key is never shared with Bob. Each transfer uses a new random AES key, allowing Bob to decrypt only the particular document sent to him.

### Receiving a Document (`receive_document`)

When Bob receives a document:

1. Bob selects a document from his transfers folder.
2. The transfer AES key is decrypted using Bob's RSA encryption private key (unlocked on demand with the transfer password and cleared after use).
3. The document is decrypted using AES-GCM, including authentication tag verification.
4. Alice's signing certificate is verified against the trusted Root CA.
5. Alice's RSA signing public key is extracted from the verified certificate.
6. The document signature is verified using RSA-PSS.
7. If all checks succeed, Bob can save the recovered document.


## 3. Mini-PKI (`certificates.py`)

Each user has two X.509 certificates issued by the same Root CA:

- **Signing certificate:** RSA public key for verifying digital signatures (KeyUsage: digital signature).
- **Encryption certificate:** RSA public key for encrypting transfer AES keys (KeyUsage: key encipherment).

### Root CA

- Created automatically at the first registration: a 3072-bit RSA key pair and a self-signed certificate (valid 10 years, `BasicConstraints(ca=True)`).
- The Root CA private key is stored in `data/ca/root_ca_key.pem`, encrypted with its own **Root CA password**, independent of all user accounts.
- The Root CA certificate (`data/ca/root_ca_cert.pem`) is public and is the trust anchor for all verifications.

### Issuing certificates at registration

1. For each of the user's two RSA keys, a CSR containing the username (CN) and the public key is created and signed with the matching private key.
2. The Root CA password is requested to unlock the CA private key.
3. The CA verifies each CSR signature and that the CSR username matches, then issues a certificate valid for one year, signed with SHA-256.
4. Certificates are saved as `data/certificates/<username>_signing.pem` and `<username>_encryption.pem`.

If the Root CA password is wrong, no certificates are issued and the registration is cancelled.

### Verifying certificates

`verify_certificate()` checks that a certificate:

1. was issued and signed by the trusted Root CA;
2. belongs to the expected username;
3. is within its validity dates;
4. has the right key usage (signing or encryption).

| Function | Purpose |
|---|---|
| `create_root_ca()` | Create the Root CA key pair and self-signed certificate |
| `create_csr()` | Generate a CSR for a user's signing or encryption key |
| `issue_certificate()` | Verify a CSR and issue a certificate signed by the Root CA |
| `issue_user_certificates()` | Issue both certificates for a new user |
| `verify_certificate()` | Verify certificate signature, identity, validity, and key usage |
| `get_verified_public_key()` | Retrieve a public key from a verified certificate |
| `get_signing_certificate_pem()` | Load the sender's signing certificate |
| `verify_signing_certificate()` | Verify the sender's certificate and return the signing public key |


## 4. Project Files

| File | Responsibility |
|---|---|
| `main.py` | Application entry point |
| `menus.py` | Registration, login, and user menu |
| `auth.py` | Authentication, KEK derivation, and user key management |
| `UserSession.py` | Unlocked user keys during an active session |
| `storage.py` | JSON storage and document/transfer directory helpers |
| `crypto.py` | AES-GCM, RSA-PSS, and RSA-OAEP operations |
| `transfers.py` | Sending and receiving encrypted, signed documents |
| `certificates.py` | Root CA, CSR, certificate issuance and verification |
| `test_vault.py` | Automated tests (uses a temporary data folder) |

## 5. Requirements

- Python 3.9 or newer recommended.
- Install dependencies:

python -m pip install -r requirements.txt

## 6. Run

From the project directory:

python main.py

The current user menu is:

[1] Upload and encrypt a document
[2] List my documents
[3] Download and decrypt a document
[4] Send a document
[5] Received documents
[6] Logout
[7] Exit

## 7. Tests

Run the automated tests from the project directory:

python test_vault.py

They use a temporary data folder (real accounts are not touched) and cover:

- RSA-PSS signatures and RSA-OAEP encryption, tested independently.
- Two-password registration/login, on-demand RSA key unlocking, and wrong transfer password rejection.
- The complete Alice-to-Bob transfer workflow.
- Failure cases: modified ciphertext, invalid signatures, invalid certificates (wrong user, not issued by the Root CA, wrong key usage), wrong Root CA password, and incorrect recipients.


**Security note:** This is a local educational prototype. User directories organize files at the application level but do not provide operating-system access control. The `data/` directory contains sensitive account information and encrypted private keys and should not be committed to Git.
