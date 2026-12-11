"""Verify SM-DP+ identity checks in ES9+ cancellation."""

import base64
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from pySim.esim import rsp


@pytest.mark.parametrize("oid_matches", [True, False])
def test_cancel_session_checks_registered_smdp_identity(oid_matches):
    source = Path(__file__).resolve().parents[2] / "osmo-smdpp.py"
    spec = importlib.util.spec_from_file_location("falcon_smdpp_cancel", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    key = ec.generate_private_key(ec.SECP256R1())
    transaction = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected_oid = "1.3.6.1.4.1.55555.1"
    signed = {
        "transactionId": transaction,
        "smdpOid": expected_oid if oid_matches else "1.3.6.1.4.1.55555.2",
        "reason": 2,
    }
    signed_der = rsp.asn1.encode("EuiccCancelSessionSigned", signed)
    der_signature = key.sign(signed_der, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_signature)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    response = rsp.asn1.encode(
        "CancelSessionResponse",
        (
            "cancelSessionResponseOk",
            {"euiccCancelSessionSigned": signed, "euiccCancelSessionSignature": signature},
        ),
    )
    transaction_hex = transaction.hex().upper()
    cert = SimpleNamespace(public_key=key.public_key)
    san = x509.SubjectAlternativeName([x509.RegisteredID(x509.ObjectIdentifier(expected_oid))])
    server = SimpleNamespace(
        rss={transaction_hex: SimpleNamespace(euicc_cert=cert)},
        dp_auth=SimpleNamespace(get_subject_alt_name=lambda: san),
        _ecdsa_verify=module.SmDppHttpServer._ecdsa_verify,
    )
    content = {
        "transactionId": transaction_hex,
        "cancelSessionResponse": base64.b64encode(response).decode(),
    }
    handler = module.SmDppHttpServer.cancelSession.__wrapped__
    if oid_matches:
        assert handler(server, None, content) == {"transactionId": transaction_hex}
        assert transaction_hex not in server.rss
    else:
        with pytest.raises(module.ApiError) as error:
            handler(server, None, content)
        assert error.value.status_code["subjectCode"] == "8.8"
        assert error.value.status_code["reasonCode"] == "3.10"
        assert transaction_hex in server.rss
