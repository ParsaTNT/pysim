"""Focused tests for eSIM certificate-chain verification failures."""

import unittest
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pySim.esim.x509_cert import CertificateExpiredError, CertificateSet, VerifyError, oid


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(
    subject: x509.Name,
    issuer: x509.Name,
    public_key: ec.EllipticCurvePublicKey,
    signer_key: ec.EllipticCurvePrivateKey,
    authority_key_id: bytes,
    *,
    is_ca: bool,
    not_before: datetime,
    not_after: datetime,
    is_ci_root: bool = False,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=is_ca,
                crl_sign=is_ca,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=authority_key_id,
                authority_cert_issuer=None,
                authority_cert_serial_number=None,
            ),
            critical=False,
        )
    )
    if is_ci_root:
        builder = builder.add_extension(
            x509.CertificatePolicies([x509.PolicyInformation(oid.id_rspRole_ci, None)]),
            critical=False,
        )
    return builder.sign(signer_key, hashes.SHA256())


class CertificateChainVerificationTest(unittest.TestCase):
    def setUp(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = _certificate(
            _name("Test CI"),
            _name("Test CI"),
            self.root_key.public_key(),
            self.root_key,
            b"root-key-id",
            is_ca=True,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=30),
            is_ci_root=True,
        )

    def test_invalid_signature_is_reported_as_verify_error(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        unrelated_key = ec.generate_private_key(ec.SECP256R1())
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = _certificate(
            _name("Test eUICC"),
            self.root.subject,
            leaf_key.public_key(),
            unrelated_key,
            self.root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest,
            is_ca=False,
            not_before=now - timedelta(minutes=1),
            not_after=now + timedelta(days=1),
        )

        with self.assertRaises(VerifyError):
            CertificateSet(self.root).verify_cert_chain(leaf)

    def test_expired_leaf_is_rejected(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = _certificate(
            _name("Test eUICC"),
            self.root.subject,
            leaf_key.public_key(),
            self.root_key,
            self.root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest,
            is_ca=False,
            not_before=now - timedelta(days=2),
            not_after=now - timedelta(days=1),
        )

        with self.assertRaises(CertificateExpiredError):
            CertificateSet(self.root).verify_cert_chain(leaf)


if __name__ == "__main__":
    unittest.main()
