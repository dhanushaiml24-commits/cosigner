"""C7: deterministic local-only sandbox with durable idempotent settlement."""

from __future__ import annotations

import pytest

from cosigner.sandbox import (
    FAILED,
    SETTLED,
    LocalSandbox,
    SandboxRejected,
    SandboxUnavailable,
    sandbox_id_for,
)


def settle(sandbox: LocalSandbox, key: str = "pay-1", amount: int = 125000, **kwargs):
    return sandbox.settle(
        idempotency_key=key,
        amount=amount,
        currency=kwargs.get("currency", "INR"),
        destination_account=kwargs.get("destination_account", "HDFC-221044"),
        mode=kwargs.get("mode", "RULES_ONLY"),
        automated=kwargs.get("automated", True),
        note=kwargs.get("note", "AUTOMATED DRAFT - LOCAL SANDBOX ONLY"),
    )


def test_settlement_is_deterministic_and_stays_in_home(settings) -> None:
    sandbox = LocalSandbox(settings)
    result = settle(sandbox)
    assert result.state == SETTLED
    assert result.sandbox_id.startswith("sbx-")
    assert result.mode == "RULES_ONLY"
    assert result.automated is True
    assert sandbox.path.is_relative_to(settings.home)
    assert sandbox.path.is_file()


def test_repeated_key_returns_the_original_result(settings) -> None:
    first = settle(LocalSandbox(settings))
    second = settle(LocalSandbox(settings), amount=999999)
    assert second == first
    assert len(LocalSandbox(settings).records()) == 1


def test_unreachable_sandbox_raises_and_records_nothing(settings) -> None:
    sandbox = LocalSandbox(settings, unreachable=True)
    assert sandbox.probe() is False
    with pytest.raises(SandboxUnavailable):
        settle(sandbox)
    assert sandbox.records() == {}


def test_non_positive_amount_and_bad_currency_fail(settings) -> None:
    assert settle(LocalSandbox(settings), "pay-zero", 0).state == FAILED
    assert settle(LocalSandbox(settings), "pay-neg", -100).state == FAILED
    bad = settle(LocalSandbox(settings), "pay-bad", currency="DOLLARS")
    assert bad.state == FAILED and bad.error == "INVALID_CURRENCY"


def test_automated_drafts_and_labeled_mode_are_required(settings) -> None:
    with pytest.raises(SandboxRejected):
        settle(LocalSandbox(settings), automated=False)
    with pytest.raises(SandboxRejected):
        settle(LocalSandbox(settings), mode="UNLABELED")
    with pytest.raises(SandboxRejected):
        settle(LocalSandbox(settings), destination_account="")


def test_sandbox_id_binds_to_idempotency_key_and_payload(settings) -> None:
    payload = {"amount": 125000, "currency": "INR"}
    first = sandbox_id_for("pay-a", payload)
    assert first == sandbox_id_for("pay-a", payload)
    assert first != sandbox_id_for("pay-b", payload)
    assert first != sandbox_id_for("pay-a", {**payload, "amount": 1})
