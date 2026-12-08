
"""Certificate management for the Secure Document Vault."""


def create_root_ca():
    """Create the Root CA and its self-signed X.509 certificate."""

    # TODO: Generate the Root CA private/public key pair.
    # TODO: Encrypt and save the CA private key.
    # TODO: Create a self-signed X.509 Root CA certificate.
    # TODO: Save the Root CA certificate.

    raise NotImplementedError("Root CA creation is not implemented yet.")


def create_csr(username, private_key, purpose):
    """Create a Certificate Signing Request for a user's RSA key."""

    # TODO: Create a CSR containing the username and public key.
    # TODO: Sign the CSR using the corresponding RSA private key.
    # TODO: Support both signing and encryption key purposes.

    raise NotImplementedError("CSR creation is not implemented yet.")


def issue_certificate(csr, username, purpose):
    """Issue a user certificate signed by the Root CA."""

    # TODO: Load the Root CA certificate and private key.
    # TODO: Verify the CSR signature.
    # TODO: Check the requested username and key purpose.
    # TODO: Create an X.509 certificate using CertificateBuilder.
    # TODO: Sign the certificate using the CA private key.
    # TODO: Save the certificate as PEM.

    raise NotImplementedError("Certificate issuance is not implemented yet.")


def verify_certificate(certificate, expected_username, purpose):
    """Verify a user's certificate against the trusted Root CA."""

    # TODO: Load the trusted Root CA certificate.
    # TODO: Check certificate issuer and expected username.
    # TODO: Check key usage (signing or encryption).
    # TODO: Verify the certificate signature using the CA public key.
    # TODO: Optionally check certificate validity dates.

    raise NotImplementedError("Certificate verification is not implemented yet.")


def get_verified_public_key(username, purpose):
    """Return a user's public key from a verified certificate."""

    # TODO: Load the user's signing or encryption certificate.
    # TODO: Verify the certificate using verify_certificate().
    # TODO: Extract and return certificate.public_key().

    raise NotImplementedError("Public key retrieval is not implemented yet.")


def get_signing_certificate_pem(username):
    """Return the user's signing certificate as PEM bytes."""

    # TODO: Locate the user's signing certificate.
    # TODO: Read the certificate from disk.
    # TODO: Return the PEM-encoded certificate bytes.

    raise NotImplementedError("Certificate loading is not implemented yet.")


def verify_signing_certificate(certificate_pem, expected_username):
    """Verify a signing certificate and return its public key."""

    # TODO: Deserialize the PEM certificate.
    # TODO: Verify it against the trusted Root CA.
    # TODO: Check the expected username and signing key usage.
    # TODO: Return the verified signing public key.

    raise NotImplementedError("Signing certificate verification is not implemented yet.")
