"""Mini-PKI for the Secure Document Vault: Root CA, CSRs, and user certificates."""

import datetime
from getpass import getpass

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

from storage import DATA_DIR

CA_DIR = DATA_DIR / "ca"
CA_KEY_FILE = CA_DIR / "root_ca_key.pem"
CA_CERT_FILE = CA_DIR / "root_ca_cert.pem"
CERTS_DIR = DATA_DIR / "certificates"

PURPOSES = ("signing", "encryption")


def _check_purpose(purpose):
    if purpose not in PURPOSES:
        raise ValueError("Unknown certificate purpose")


def _certificate_path(username, purpose):
    """Return data/certificates/<username>_<purpose>.pem"""
    _check_purpose(purpose)
    if not username or "/" in username or "\\" in username or username in {".", ".."}:
        raise ValueError("Invalid username")
    return CERTS_DIR / f"{username}_{purpose}.pem"


def _key_usage(signing=False, encryption=False, ca=False):
    """Build the KeyUsage extension that says what a certificate's key may be used for."""
    return x509.KeyUsage(
        digital_signature=signing,
        content_commitment=False,
        key_encipherment=encryption,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )


def _common_name(name):
    """Return the CN (username) from an X.509 name, or None."""
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return values[0].value if values else None


def create_root_ca():
    """Create the Root CA and its self-signed X.509 certificate."""

    print("\n--- Create Root CA (first time only) ---")
    ca_password = getpass("Choose a Root CA password: ")
    if not ca_password:
        raise ValueError("Root CA password cannot be empty")

    # Generate the Root CA key pair
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    # Self-signed certificate: subject and issuer are the same
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Secure Document Vault Root CA")
    ])
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(ca=True), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    # Save the CA private key encrypted with its own password
    # (independent of every user account), and the public CA certificate
    CA_DIR.mkdir(parents=True, exist_ok=True)
    CA_KEY_FILE.write_bytes(ca_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            ca_password.encode("utf-8")
        ),
    ))
    CA_CERT_FILE.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    print("Root CA created.")
    return ca_key, ca_cert


def load_root_ca_certificate():
    """Load the trusted Root CA certificate (public, no password needed)."""
    return x509.load_pem_x509_certificate(CA_CERT_FILE.read_bytes())


def unlock_root_ca():
    """Return the CA private key and certificate. Creates the CA the first time."""

    if not CA_KEY_FILE.exists() or not CA_CERT_FILE.exists():
        return create_root_ca()

    ca_password = getpass("Root CA password: ")
    try:
        ca_key = serialization.load_pem_private_key(
            CA_KEY_FILE.read_bytes(),
            password=ca_password.encode("utf-8"),
        )
    except (ValueError, TypeError):
        raise ValueError("Wrong Root CA password")

    return ca_key, load_root_ca_certificate()


def create_csr(username, private_key, purpose):
    """Create a Certificate Signing Request for a user's RSA key."""

    _check_purpose(purpose)

    # The CSR contains the username and the public key,
    # and is signed with the private key to prove the user owns it
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, username)
        ]))
        .sign(private_key, hashes.SHA256())
    )
    return csr


def issue_certificate(csr, username, purpose, ca_key=None, ca_cert=None):
    """Issue a user certificate signed by the Root CA."""

    _check_purpose(purpose)
    if ca_key is None or ca_cert is None:
        ca_key, ca_cert = unlock_root_ca()

    # Verify the CSR signature and the requested username
    if not csr.is_signature_valid:
        raise ValueError("Invalid CSR signature")
    if _common_name(csr.subject) != username:
        raise ValueError("CSR username does not match")

    now = datetime.datetime.now(datetime.timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            _key_usage(
                signing=(purpose == "signing"),
                encryption=(purpose == "encryption"),
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # Save the certificate as PEM
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    _certificate_path(username, purpose).write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )
    return certificate


def issue_user_certificates(username, signing_private_key, encryption_private_key):
    """Issue both certificates for a new user (asks for the Root CA password once)."""

    ca_key, ca_cert = unlock_root_ca()

    for purpose, private_key in (
        ("signing", signing_private_key),
        ("encryption", encryption_private_key),
    ):
        csr = create_csr(username, private_key, purpose)
        issue_certificate(csr, username, purpose, ca_key, ca_cert)


def verify_certificate(certificate, expected_username, purpose):
    """Verify a user's certificate against the trusted Root CA. Raises ValueError if invalid."""

    _check_purpose(purpose)

    try:
        root_cert = load_root_ca_certificate()
    except (OSError, ValueError):
        raise ValueError("Trusted Root CA certificate not found")

    # 1. Issued by our Root CA: verify the CA's signature by hand.
    # The CA signed the "to be signed" part (tbs_certificate_bytes) with its
    # private key (RSA PKCS#1 v1.5 + SHA-256), so we check that signature
    # with the Root CA public key.
    if certificate.issuer != root_cert.subject:
        raise ValueError("Certificate was not issued by the trusted Root CA")
    try:
        root_cert.public_key().verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm,
        )
    except (InvalidSignature, ValueError, TypeError):
        raise ValueError("Certificate was not issued by the trusted Root CA")

    # 2. Belongs to the expected user
    if _common_name(certificate.subject) != expected_username:
        raise ValueError("Certificate does not belong to the expected user")

    # 3. Within its validity dates
    now = datetime.datetime.now(datetime.timezone.utc)
    if now < certificate.not_valid_before_utc or now > certificate.not_valid_after_utc:
        raise ValueError("Certificate is expired or not yet valid")

    # 4. Right key usage (signing or encryption)
    try:
        key_usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise ValueError("Certificate has no key usage")

    if purpose == "signing" and not key_usage.digital_signature:
        raise ValueError("Certificate is not for signing")
    if purpose == "encryption" and not key_usage.key_encipherment:
        raise ValueError("Certificate is not for encryption")

    return True


def get_verified_public_key(username, purpose):
    """Return a user's public key from a verified certificate."""

    certificate = x509.load_pem_x509_certificate(
        _certificate_path(username, purpose).read_bytes()
    )
    verify_certificate(certificate, username, purpose)
    return certificate.public_key()


def get_signing_certificate_pem(username):
    """Return the user's signing certificate as PEM bytes."""
    return _certificate_path(username, "signing").read_bytes()


def verify_signing_certificate(certificate_pem, expected_username):
    """Verify a signing certificate and return its public key."""

    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem)
    except ValueError:
        raise ValueError("Invalid certificate")

    verify_certificate(certificate, expected_username, "signing")
    return certificate.public_key()
