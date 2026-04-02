# pallet-rwa - ERC-3643 compliant RWA transfer compliance with DeDi issuer trust

## Summary

This proposes a new pallet - `pallet-rwa` - that enforces ERC-3643 compliant transfer restrictions for Real World Asset (RWA) tokens on CORD, using DeDi as the issuer trust registry.

The core idea: before any RWA token transfer executes, both the sender and receiver must hold valid, non-revoked KYC credentials issued by a currently trusted issuer. If the issuer is later suspended in DeDi, every credential they issued is immediately blocked - no need to revoke each one individually.

Draft implementation: https://github.com/zeel991/pallet-rwa

---

## Motivation

CORD already has all the primitives needed for ERC-3643 compliance (`pallet-chain-space`, `pallet-statement`, `pallet-asset`). What is missing is the compliance gate - a mechanism that checks transfer eligibility before a transfer executes.

The reference EVM implementation ([amarts/erc3643-rwa-tokens](https://github.com/amarts/erc3643-rwa-tokens)) on Polygon shows how this works in Solidity. A close reading of those contracts reveals several gaps that this proposal addresses:

| Feature | Polygon (ERC-3643) | CORD (this proposal) |
|---|---|---|
| Per-user identity contract | Required (ONCHAINID) | Not needed |
| Issuer trust model | Single admin key or AGENT_ROLE | `TrustedIssuers` + DeDi namespace |
| `isVerified()` | Boolean flag only | Hash + issuer + expiry + revocation |
| Issuer revocation cascades | No - per-claim only | Yes - suspend issuer blocks all |
| `canTransfer()` | Always returns `true` (stub) | Full 10-step enforcement |
| Freeze per holder | Yes | Yes - address freeze + partial freeze |
| Emergency pause | Yes - whole token | Yes - per asset |
| Forced transfer | Yes - admin bypass | Yes - AdminOrigin bypass |
| Country / jurisdiction rules | Stored, not enforced | Enforced in `can_transfer()` |
| Gas per KYC registration | Yes | No (CORD is tokenless) |
| Off-chain issuer registry | None | DeDi |

---

## Architecture

```
KYC Issuers (UIDAI, DigiLocker, licensed banks)
  └── Publish signing keys + status to DeDi
        │
        │  DeDi Watch notification (event-driven, not polling)
        ▼
Relayer service (off-chain)
  └── Subscribes to DeDi Watch on each issuer's record
  └── On status change: submits update_issuer_status() to CORD
        │
        ▼
CORD (on-chain enforcement)
  ├── TrustedIssuers      AccountId → Active | Suspended
  ├── HolderCredential    AccountId → hash + issuer + country + expiry
  ├── HolderCountry       AccountId → ISO country code (u16)
  ├── FrozenHolders       AccountId → bool
  ├── PartialFreeze       AccountId → u128
  ├── AssetPaused         AssetId → bool
  └── JurisdictionRules   AssetId → [allowed country codes]
        │
        └── pallet-rwa::can_transfer(asset_id, from, to)
              1.  Asset not paused?
              2.  Sender not address-frozen?
              3.  Receiver not address-frozen?
              4.  Sender has a credential?
              5.  Receiver has a credential?
              6.  Sender credential not revoked or expired?
              7.  Receiver credential not revoked or expired?
              8.  Sender's issuer still Active in DeDi?
              9.  Receiver's issuer still Active in DeDi?
              10. Receiver's country allowed for this asset?
                    │
                    ▼
              pallet-asset::transfer() executes
```

---

## Design decisions and what was discarded

### Decision 1: Standalone pallet vs modifying pallet-asset

**Considered:** Adding compliance logic directly inside `pallet-asset::transfer()`.

**Discarded because:** `pallet-asset` is already in use. Modifying it risks breaking existing integrations. The cleaner approach is an `RwaTransferHook` trait that `pallet-asset` calls optionally - runtimes without compliance wire `type RwaTransferHook = ()` (no-op) and get zero behaviour change.

**Decision:** Standalone `pallet-rwa` with a hook trait. Additive, backward compatible.

---

### Decision 2: OCW polling vs DeDi Watch

**Considered:** An off-chain worker (OCW) that polls DeDi every N blocks and submits unsigned transactions to update `TrustedIssuers` on-chain.

**Discarded because:**

- **Not scalable** - polling every issuer every N blocks grows linearly with issuer count. At 100 issuers polling every 10 blocks, that is 10 DeDi API calls per block regardless of whether anything changed.
- **Unnecessary lag** - a status change in DeDi takes up to N blocks to propagate on-chain even when the chain is idle.
- **Pallet complexity** - the OCW approach required `LastOcwRun`, `OcwInterval`, `DediEndpoint`, `IssuerDediKey`, `SendTransactionTypes`, `validate_unsigned`, and replay protection. Significant surface area for a mechanism that a simple relayer replaces cleanly.

**Decision:** DeDi's **Watch feature** is the right primitive. Subscribe to a specific issuer record - DeDi fires a notification only when that record actually changes. The relayer submits the extrinsic to CORD. Event-driven, no polling, scales to any number of issuers.


---

### Decision 3: DeDi as KYC holder registry vs issuer registry

**Considered:** Using DeDi to store per-holder KYC status - publishing whether a given wallet has been KYC'd.

**Discarded because:** DeDi is explicitly designed for **public** registries. Per-holder KYC status is sensitive personal data. Publishing it likely violates India's DPDP Act and is contrary to DeDi's stated purpose.

**Decision:** DeDi stores **issuer trust data** - signing keys, active status, trusted namespaces. Per-holder credentials are stored on CORD with only a hash on-chain and actual data off-chain.

---



## Pallet interface

### Storage

| Storage | Key | Value | Description |
|---|---|---|---|
| `TrustedIssuers` | `AccountId` | `IssuerStatus` | Active or Suspended - updated by DeDi relayer |
| `HolderCredential` | `AccountId` | `CredentialOf` | KYC credential per holder |
| `HolderCountry` | `AccountId` | `u16` | ISO 3166-1 country code (India = 356) |
| `FrozenHolders` | `AccountId` | `bool` | Full address freeze |
| `PartialFreeze` | `AccountId` | `u128` | Advisory frozen token amount |
| `AssetPaused` | `AssetId` | `bool` | Emergency pause per asset |
| `JurisdictionRules` | `AssetId` | `[u16]` | Allowed country codes (empty = all) |

### Extrinsics

**Issuer management (AdminOrigin)**

| Extrinsic | Description |
|---|---|
| `add_trusted_issuer(issuer)` | Bootstrap: register a new trusted issuer |
| `remove_trusted_issuer(issuer)` | Remove issuer - immediately blocks all their credentials |
| `update_issuer_status(issuer, status)` | Primary DeDi integration point - called by relayer on Watch event |

**Credential management (trusted issuer)**

| Extrinsic | Description |
|---|---|
| `register_credential(holder, hash, country, expiry)` | Register KYC credential with country code |
| `revoke_credential(holder)` | Revoke a holder's credential |

**Freeze management (AdminOrigin)**

| Extrinsic | Description |
|---|---|
| `set_address_frozen(holder, frozen)` | Freeze or unfreeze an address entirely |
| `freeze_partial(holder, amount)` | Lock a specific token amount for a holder |
| `unfreeze_partial(holder, amount)` | Release a frozen token amount |

**Asset controls (AdminOrigin)**

| Extrinsic | Description |
|---|---|
| `pause_asset(asset_id)` | Emergency pause - blocks all transfers of that asset |
| `unpause_asset(asset_id)` | Restore normal transfers |
| `force_transfer(asset_id, from, to)` | Admin-mandated transfer - bypasses sender checks, still verifies receiver |

**Jurisdiction (AdminOrigin)**

| Extrinsic | Description |
|---|---|
| `set_jurisdiction_rules(asset_id, [country_codes])` | Restrict asset to specific countries. `[356]` = India only (FEMA) |

### Key behaviours

**Issuer suspension cascades**

When `update_issuer_status(issuer, Suspended)` is called, `can_transfer()` immediately returns an error for every holder whose credential was issued by that issuer - without iterating or revoking credentials individually.

**Jurisdiction enforcement for land**

Agricultural land under FEMA can only be held by Indian residents. Call `set_jurisdiction_rules(land_asset_id, [356])` once - all subsequent transfers to non-Indian holders are blocked at step 10 of `can_transfer()`.

**Forced transfer**

For court-ordered transfers, insolvency, or legal recovery. Bypasses sender-side freeze and credential checks. Receiver KYC and jurisdiction rules still apply - you cannot force-transfer to an unverified or jurisdictionally ineligible receiver.

**Partial freeze is advisory**

`PartialFreeze` stores the frozen amount but does not block transfers on its own. `pallet-asset` reads it via `pallet_rwa::Pallet::<T>::frozen_amount(holder)` and enforces `balance - frozen >= transfer_amount` before executing.

---

## ERC-3643 mapping

| ERC-3643 Concept | CORD / pallet-rwa |
|---|---|
| `TrustedIssuersRegistry` | `TrustedIssuers` storage + DeDi namespace |
| `IdentityRegistry` | `HolderCredential` + `HolderCountry` |
| `Claim / ClaimTopic` | `CredentialOf` - hash + issuer + expiry |
| `Compliance.canTransfer()` | `can_transfer()` - 10-step on-chain check |
| Trusted issuer revocation | `update_issuer_status(Suspended)` via relayer |
| Claim revocation | `revoke_credential()` by issuer |
| `setAddressFrozen` | `set_address_frozen()` |
| `freezePartialTokens` | `freeze_partial()` |
| `pause()` / `unpause()` | `pause_asset()` / `unpause_asset()` |
| `forcedTransfer()` | `force_transfer()` |
| `investorCountry` | `HolderCountry` storage |

---

## Few questions

**Q1 - DeDi Watch payload format**
The Watch feature documentation confirms event-driven notifications but does not detail the webhook payload schema. Does the notification include the new record status directly, or does the relayer need a follow-up GET to fetch current state?

**Q2 - Relayer identity and governance**
`update_issuer_status()` requires `AdminOrigin`. In production the relayer needs a CORD account with this permission. What is the right governance model - a dedicated relayer account, a multisig, or a separate `EnsureRelayer` origin type?


**Q3 - pallet-asset hook**
The compliance check needs to be called inside `pallet-asset::transfer()`. The proposed approach adds `type RwaTransferHook` to `pallet-asset`'s Config trait with `()` as the default. Is there an existing hook mechanism in `pallet-asset` we should use instead?


**Q4 - Sender-side KYC for minting**
`mint()` in the Polygon implementation checks `isVerified(to)` before minting. Should `pallet-rwa` expose a `is_verified_receiver()` helper for `pallet-asset` to call on mint, or should minting bypass compliance entirely?

---

## References

- [ERC-3643 Specification](https://eips.ethereum.org/EIPS/eip-3643)
- [Reference EVM Implementation](https://github.com/amarts/erc3643-rwa-tokens)
- [DeDi Watch Feature](https://dedi-global.gitbook.io/docs/dedi.global-developers/guides/watch-feature)
- [DeDi in Verifiable Credential Workflows](https://dedi-global.gitbook.io/docs/resources/dedi-in-verifiable-credential-workflows)
- [DeDi API Reference](https://dedi-global.gitbook.io/docs/dedi.global-developers/standard-apis)
