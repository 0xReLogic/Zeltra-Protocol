# DEC-058: CCIP Inbound/Outbound Lifecycle, Pending Settlement & Recovery

- **Status:** PROPOSED — OPEN FOR ARCHITECTURE REVIEW; NO IMPLEMENTATION AUTHORIZED
- **Tipe DEC:** CROSS-CHAIN LIFECYCLE / ACCOUNTING / FAILURE RECOVERY
- **Date:** 2026-12-15
- **Scope:** Inbound programmable token deposits to Zeltra on Arbitrum and outbound private-note spends from Zeltra to another chain.
- **Current boundary:** Inbound deposits remain the supported rail under DEC-055. Outbound private-note spends remain disabled under DEC-056.
- **Related decisions:**
  - [DEC-055: Cross-Chain CCIP Programmable Inbound Deposit & MMR Minting](DEC-055-cross-chain-ccip-programmable-inbound-deposit-and-mmr-minting.md)
  - [DEC-056: Cross-Chain CCIP Spend Sanitation & Lifecycle Monitoring](DEC-056-cross-chain-ccip-spend-sanitation-and-unified-lifecycle-monitor.md)
  - [DEC-038B: Direct MMR Deposit & Storage Cleanup](DEC-038B-contract-direct-mmr-deposit-and-storage-cleanup.md)
- **Primary reference:** [Chainlink CCIP EVM Token Pools and Manual Execution](https://docs.chain.link/ccip/v1/evm/concepts/cross-chain-token/token-pools)

> This proposal records unresolved lifecycle and recovery questions for both directions. It does not assert that a CCIP message failure is a refund, select a recovery mechanism, or authorize changes to either rail.

---

## 1. Problem

Inbound deposits and outbound spends have different source-side accounting, but both have distinct source-chain, CCIP, and destination-application steps. A source transaction can be accepted while the CCIP message is still in flight; destination execution can also fail before the destination action is complete. These states must not be collapsed into a single `failed` or `refunded` status.

For inbound Base-to-Arbitrum deposits, no existing Zeltra private note is spent on Base. For outbound spends, Zeltra does consume a private note on its source chain. The legacy outbound design performed that spend and `ccipSend` as separate transactions; therefore a later CCIP send failure could not roll back the already-confirmed source spend.

A local database update cannot establish that source tokens were returned, that a CCIP message can no longer be delivered, or that a destination action did not complete. A timeout alone is not proof of any of those conditions.

## 2. Lifecycle To Model

### A. Inbound Deposit (Source Chain → Zeltra on Arbitrum)

1. **Source transaction reverted:** The source-chain `ccipSend` transaction did not commit. The client must use the source-chain receipt as the authority for this outcome.
2. **Source transaction accepted / message in flight:** CCIP accepted the message, but destination delivery or execution is not yet confirmed. This is pending, not refunded.
3. **Destination execution failed or needs intervention:** The message may be eligible for CCIP manual execution or another documented route-specific recovery. Eligibility and recovery behavior must be verified for the actual lane and token pool; do not infer them from a database status.
4. **Message received, note not yet credited:** This state is relevant only if the receiver uses a two-phase application flow. Received tokens must remain unavailable for unrelated payouts until the note is credited or an authorized recovery is completed.
5. **Note credited:** The receiver has accepted the message, inserted the commitment into the MMR, and accounted for the received asset exactly once.
6. **Recovered / returned:** This status may be used only after a real, verifiable on-chain recovery has completed and the same message can no longer credit a note.

### B. Outbound Spend (Zeltra on Source Chain → Destination)

1. **Source transaction reverted before CCIP acceptance:** The desired atomic design must revert the proof settlement, nullifier burn, liability debit, and token transfer together if `ccipSend` fails.
2. **Source transaction accepted / message in flight:** The source spend is final and the message has been accepted. The note must not be treated as refundable merely because destination execution is pending.
3. **Destination execution failed or needs intervention:** Inspect the authoritative CCIP message and route-specific recovery options. Use manual execution only when the message is eligible; do not clear a source-chain nullifier in SQLite.
4. **Destination action completed:** Record delivery/receipt evidence and close the operation idempotently.
5. **Recovered / returned:** Possible only after a genuine on-chain recovery proves the message cannot later complete the destination action.

The CCIP message ID or a source-bound operation ID must be the stable idempotency key across transitions. SQLite and the CCIP status API are useful for indexing and display, but are not proof that assets were refunded or a destination action completed.

## 3. Non-Negotiable Safety Requirements

- Authenticate the CCIP router on Arbitrum.
- Allowlist the source-chain selector and source sender as a pair; independently allowlist supported destination tokens.
- Validate the complete received token list, amount, asset mapping, and payload before issuing a note.
- Reject duplicate message IDs and ensure one accepted message can create at most one MMR commitment and one liability credit.
- For outbound settlement, bind the destination selector, receiver/recipient, asset, amount, and fees to the verified spend/quote; the relayer must not be able to substitute them after proof verification.
- For outbound settlement, execute proof verification, nullifier burn, liability debit, token transfer, and `ccipSend` in one source-chain transaction. If the router call fails, all source-side changes must revert.
- Preserve the siloed asset-solvency invariant through every state transition.
- Do not release, refund, or re-spend value solely because a relayer, database, timeout, or external status API reports `FAILED`.
- Any recovery must be replay-safe and must prevent a late CCIP delivery from creating a second credit after value has been returned.
- Do not describe a pending or failed CCIP message as a completed refund to the user.

## 4. Design Options — Decision Deferred

### Option A: Credit the note atomically in the CCIP receiver callback

Validate the message and, in the same destination transaction, append the commitment to the MMR and update the corresponding liability. If application execution reverts, the destination transaction does not produce a credited note; investigate the CCIP message and use manual execution only when the message is eligible.

**Open concern:** The callback must remain deterministic, bounded, and robust against malformed or unsupported messages. A permanently invalid payload may not be recoverable by merely retrying it.

### Option B: Record an inbound pending deposit, then finalize it

The receiver validates and durably records the message and received assets as pending, then a permissionless, idempotent finalizer performs the MMR insertion and liability credit.

**Open concern:** Define how pending assets are represented in accounting and prevented from being spent, claimed as fees, or withdrawn before finalization. Define what happens when finalization is permanently invalid.

### Outbound: Atomic Source Settlement, Explicit Destination Recovery

The source transaction must combine the ZK spend and CCIP send. A successful source receipt means the note has been consumed and the CCIP message is in flight; it does **not** mean the destination action completed. After source acceptance, use the route's verified CCIP retry/manual-execution capability where eligible. Any additional compensation path must be an on-chain, replay-safe protocol that prevents a late destination delivery from settling the same value again.

**Open concern:** Decide the exact destination action and recovery mechanism for each supported route. An off-chain status or timeout cannot safely unlock the spent note.

Inbound options and outbound recovery are not ratified by this DEC. The team must compare failure behavior, contract complexity, solvency accounting, and operational recovery requirements before implementation.

## 5. Questions To Resolve

1. For each supported lane and token pool, what does each source and destination status prove, and which failure states are eligible for manual execution or token recovery?
2. Should the receiver credit the note atomically (Option A) or durably accept into a pending state (Option B)?
3. If Option B is selected, what exact on-chain state accounts for pending tokens, and who may finalize or recover them?
4. For outbound spends, what destination action is supported (token payout, destination Zeltra note, or both), and how is it bound to the ZK proof and signed quote?
5. Is any application-level return/refund required? If so, what on-chain evidence proves the original message can no longer be delivered or credited?
6. What confirmations and status sources are required before the wallet presents an inbound deposit or outbound spend as pending, completed, or recoverable?

## 6. Required Verification Before Ratification

Use a no-fork CCIP local simulator where supported, plus contract and accounting tests, to cover both directions:

- Inbound source `ccipSend` revert: no destination credit and no source-side success claim.
- Outbound `ccipSend` revert: the source spend, nullifier burn, liability debit, and token transfer all revert.
- Accepted source messages with delayed destination delivery: remain pending and are not reported as refunded; for outbound, the source note remains consumed.
- Successful inbound delivery: exactly one MMR append and one liability credit.
- Successful outbound delivery: exactly one source spend and one destination action, with matching amount and asset.
- Destination callback failure and documented manual-execution/retry path, where eligible.
- Duplicate delivery or repeated finalization: no duplicate MMR leaf or liability.
- Invalid source/sender pair, token, amount, payload length, or commitment: no credit and no solvency violation.
- Outbound destination/asset/amount/fee tampering: rejected before source settlement.
- Crash/restart between source acceptance, destination delivery, indexing, and finalization.
- Any proposed recovery racing with a delayed or retried delivery: never both return value and complete the destination action.

Ratification requires precise state machines for both directions, lane-specific recovery evidence, tests of success and failure paths, and explicit accounting decisions. Until then, keep inbound CCIP constrained to the already-supported DEC-055 behavior, keep outbound private-note settlement disabled under DEC-056, and do not add a database-only refund path.
