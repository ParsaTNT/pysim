"""Verify Falcon's SM-DP+ confirmation-code order and hash checks."""

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


def _module():
    source = Path(__file__).resolve().parents[2] / "osmo-smdpp.py"
    spec = importlib.util.spec_from_file_location("falcon_smdpp_confirmation", source)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_order_loads_stored_confirmation_code_hash(tmp_path: Path) -> None:
    """An order hash is loaded only for its matching ID."""
    stored_hash = bytes.fromhex("A7" * 32)
    orders_path = tmp_path / "orders.json"
    orders_path.write_text(
        json.dumps(
            {
                "orders": [
                    {
                        "matching_id": "test-order",
                        "stored_hashed_confirmation_code_hex": stored_hash.hex(),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    assert _module().load_order_confirmation_code_hash(orders_path, "test-order") == stored_hash
    assert _module().load_order_confirmation_code_hash(orders_path, "other-order") is None


def test_missing_order_file_keeps_confirmation_code_optional(tmp_path: Path) -> None:
    """The default peer remains compatible when no order store is configured."""
    assert _module().load_order_confirmation_code_hash(tmp_path / "missing.json", "order") is None


def test_order_rejects_duplicate_matching_ids(tmp_path: Path) -> None:
    """Ambiguous order metadata is rejected instead of choosing a row."""
    orders_path = tmp_path / "orders.json"
    orders_path.write_text(
        json.dumps(
            {
                "orders": [
                    {"matching_id": "duplicate"},
                    {"matching_id": "duplicate"},
                ]
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        _module().load_order_confirmation_code_hash(orders_path, "duplicate")


@pytest.mark.parametrize(
    ("received", "expected_reason"),
    [
        (None, "2.2"),
        (b"\x00" * 32, "3.8"),
    ],
    ids=["missing-hash", "wrong-hash"],
)
def test_rejects_missing_or_wrong_transaction_bound_hash(
    received: bytes | None, expected_reason: str
) -> None:
    """Missing and incorrect hashes map to their specified status codes."""
    module = _module()
    stored_hash = hashlib.sha256(b"synthetic-confirmation-code").digest()
    transaction_id = bytes.fromhex("00112233445566778899AABBCCDDEEFF")

    with pytest.raises(module.ApiError) as error:
        module.verify_order_confirmation_code_hash(stored_hash, transaction_id, received)

    assert error.value.status_code["subjectCode"] == "8.2.7"
    assert error.value.status_code["reasonCode"] == expected_reason


def test_accepts_matching_transaction_bound_hash() -> None:
    """A correctly derived transaction-bound hash is accepted."""
    module = _module()
    stored_hash = hashlib.sha256(b"synthetic-confirmation-code").digest()
    transaction_id = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    expected = hashlib.sha256(stored_hash + transaction_id).digest()

    assert module.verify_order_confirmation_code_hash(stored_hash, transaction_id, expected) is None
