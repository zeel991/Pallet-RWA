//! # Pallet RWA
//!
//! ERC-3643 compliant transfer compliance for Real World Asset (RWA) tokens on CORD.
//!
//! ## Architecture
//!
//! KYC Issuers (UIDAI, DigiLocker, licensed banks)
//!   └── Publish signing keys + status to DeDi
//!         │
//!         │  DeDi Watch notification (event-driven)
//!         ▼
//! Relayer service (off-chain)
//!   └── Subscribes to DeDi Watch on each issuer's record
//!   └── On status change: submits update_issuer_status() to CORD
//!         │
//!         ▼
//! CORD (on-chain enforcement)
//!   pallet-rwa::can_transfer(asset_id, from, to)
//!     1.  Asset not paused?
//!     2.  Sender not frozen?
//!     3.  Receiver not frozen?
//!     4.  Sender has a valid credential?
//!     5.  Receiver has a valid credential?
//!     6.  Sender credential not revoked or expired?
//!     7.  Receiver credential not revoked or expired?
//!     8.  Sender issuer still Active in DeDi?
//!     9.  Receiver issuer still Active in DeDi?
//!     10. Receiver country allowed for this asset?
//!           │
//!           ▼
//!   pallet-asset::transfer() executes
//!
//! ## Comparison with EVM (Polygon) implementation
//!
//! | Feature                       | Polygon (ERC-3643)            | CORD (pallet-rwa)                   |
//! |-------------------------------|-------------------------------|-------------------------------------|
//! | Per-user identity contract    | Required (ONCHAINID)          | Not needed                          |
//! | Issuer trust model            | Single admin key              | TrustedIssuers + DeDi namespace     |
//! | Issuer revocation cascades    | No - per-claim revocation     | Yes - suspend issuer blocks all     |
//! | KYC claim verification        | Boolean flag only             | Hash + issuer + expiry + revocation |
//! | Gas per KYC registration      | Yes                           | No (CORD is tokenless)              |
//! | Freeze per holder             | Yes                           | Yes - FrozenHolders + PartialFreeze |
//! | Emergency pause               | Yes - whole token             | Yes - per asset                     |
//! | Forced transfer               | Yes - admin bypass            | Yes - AdminOrigin bypass            |
//! | Country / jurisdiction rules  | Stored, not enforced          | Enforced in can_transfer()          |
//! | Off-chain issuer registry     | None                          | DeDi (Watch-based sync)             |
//!
//! ## ERC-3643 Mapping
//!
//! | ERC-3643 Concept         | This Pallet                                      |
//! |--------------------------|--------------------------------------------------|
//! | TrustedIssuersRegistry   | TrustedIssuers - synced from DeDi via relayer    |
//! | IdentityRegistry         | HolderCredential + HolderCountry                 |
//! | Claim / ClaimTopic       | CredentialOf - hash + issuer + expiry            |
//! | Compliance.canTransfer   | can_transfer() - 10-step on-chain check          |
//! | Address freeze           | FrozenHolders + PartialFreeze                    |
//! | Token pause              | AssetPaused                                      |
//! | Forced transfer          | force_transfer() extrinsic                       |
//! | Country / jurisdiction   | HolderCountry + JurisdictionRules                |

#![cfg_attr(not(feature = "std"), no_std)]

use frame::prelude::*;

pub use pallet::*;

#[frame::pallet]
pub mod pallet {
	use super::*;
	use frame::deps::codec::DecodeWithMemTracking;

	// -----------------------------------------------------------------------
	// Types
	// -----------------------------------------------------------------------

	/// Status of a KYC issuer.
	///
	/// Updated by the DeDi-CORD relayer when DeDi Watch fires a notification.
	#[derive(
		Encode, Decode, Clone, PartialEq, Eq, RuntimeDebug, TypeInfo, MaxEncodedLen, DecodeWithMemTracking,
	)]
	pub enum IssuerStatus {
		/// Issuer is active - credentials they issued are trusted.
		Active,
		/// Issuer has been suspended in DeDi - all their credentials are blocked.
		/// Suspension cascades: no need to revoke individual credentials.
		Suspended,
	}

	/// A KYC credential stored on-chain for a holder.
	///
	/// credential_hash is the hash of the off-chain KYC document or
	/// CORD statement digest. Actual PII never touches the chain.
	#[derive(
		Encode, Decode, Clone, PartialEq, Eq, RuntimeDebug, TypeInfo, MaxEncodedLen, DecodeWithMemTracking,
	)]
	pub struct CredentialOf<AccountId, BlockNumber> {
		/// Hash of the off-chain KYC document / CORD statement digest.
		pub credential_hash: [u8; 32],
		/// The trusted issuer who registered this credential.
		pub issuer: AccountId,
		/// Optional block number expiry. None = no expiry.
		pub expires_at: Option<BlockNumber>,
		/// Whether this credential has been explicitly revoked.
		pub revoked: bool,
	}

	// -----------------------------------------------------------------------
	// Pallet
	// -----------------------------------------------------------------------

	#[pallet::pallet]
	pub struct Pallet<T>(_);

	#[pallet::config]
	pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
		/// Origin for admin operations: managing issuers, freeze, pause,
		/// jurisdiction rules, and forced transfers.
		/// In production: governance multisig or council.
		type AdminOrigin: EnsureOrigin<Self::RuntimeOrigin>;

		/// Maximum number of allowed country codes per asset jurisdiction rule.
		#[pallet::constant]
		type MaxCountriesPerAsset: Get<u32>;

		/// Asset identifier type - must match pallet-asset's AssetId.
		type AssetId: Parameter
			+ Member
			+ Copy
			+ MaxEncodedLen
			+ Default;
	}

	// -----------------------------------------------------------------------
	// Storage
	// -----------------------------------------------------------------------

	/// Trusted KYC issuers and their current status.
	///
	/// Written by add_trusted_issuer (bootstrap) and update_issuer_status
	/// (DeDi relayer). Maps to ERC-3643's TrustedIssuersRegistry.
	///
	/// Suspending an issuer immediately blocks all their credentials in
	/// can_transfer() - no need to revoke individually.
	#[pallet::storage]
	#[pallet::getter(fn trusted_issuers)]
	pub type TrustedIssuers<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AccountId, IssuerStatus, OptionQuery>;

	/// KYC credential per holder.
	///
	/// Maps to ERC-3643's IdentityRegistry.
	#[pallet::storage]
	#[pallet::getter(fn holder_credential)]
	pub type HolderCredential<T: Config> = StorageMap<
		_,
		Blake2_128Concat,
		T::AccountId,
		CredentialOf<T::AccountId, BlockNumberFor<T>>,
		OptionQuery,
	>;

	/// ISO 3166-1 numeric country code per holder.
	///
	/// Used for jurisdiction-based transfer rules (e.g. FEMA restrictions
	/// on agricultural land in India - only country code 356 allowed).
	/// Set when credential is registered.
	#[pallet::storage]
	#[pallet::getter(fn holder_country)]
	pub type HolderCountry<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AccountId, u16, OptionQuery>;

	/// Full address freeze status per holder.
	///
	/// When true, the holder cannot send or receive transfers.
	/// Maps to ERC-3643's setAddressFrozen.
	#[pallet::storage]
	#[pallet::getter(fn frozen_holders)]
	pub type FrozenHolders<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AccountId, bool, ValueQuery>;

	/// Amount of tokens frozen per holder (advisory - enforced by pallet-asset).
	///
	/// The asset pallet reads this to ensure balance - frozen >= transfer_amount.
	/// Maps to ERC-3643's freezePartialTokens.
	#[pallet::storage]
	#[pallet::getter(fn partial_freeze)]
	pub type PartialFreeze<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;

	/// Emergency pause state per asset.
	///
	/// When true, all transfers of that asset are blocked regardless of
	/// KYC status. Maps to ERC-3643's pause().
	#[pallet::storage]
	#[pallet::getter(fn asset_paused)]
	pub type AssetPaused<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AssetId, bool, ValueQuery>;

	/// Allowed country codes per asset.
	///
	/// If non-empty, only holders with a country code in this list can
	/// receive transfers of this asset. Empty = all countries allowed.
	///
	/// Example: set to [356] for Indian-only land assets (FEMA compliance).
	#[pallet::storage]
	#[pallet::getter(fn jurisdiction_rules)]
	pub type JurisdictionRules<T: Config> = StorageMap<
		_,
		Blake2_128Concat,
		T::AssetId,
		BoundedVec<u16, T::MaxCountriesPerAsset>,
		ValueQuery,
	>;

	// -----------------------------------------------------------------------
	// Events
	// -----------------------------------------------------------------------

	#[pallet::event]
	#[pallet::generate_deposit(pub(super) fn deposit_event)]
	pub enum Event<T: Config> {
		/// A trusted issuer was added.
		TrustedIssuerAdded { issuer: T::AccountId },
		/// A trusted issuer was removed.
		TrustedIssuerRemoved { issuer: T::AccountId },
		/// Issuer status updated by the DeDi relayer.
		IssuerStatusUpdated { issuer: T::AccountId, status: IssuerStatus },
		/// A KYC credential was registered for a holder.
		CredentialRegistered {
			holder: T::AccountId,
			issuer: T::AccountId,
			country: u16,
			credential_hash: [u8; 32],
		},
		/// A KYC credential was revoked.
		CredentialRevoked { holder: T::AccountId, issuer: T::AccountId },
		/// A holder's address was frozen or unfrozen.
		AddressFreezeSet { holder: T::AccountId, frozen: bool },
		/// Tokens were partially frozen for a holder.
		PartialFreezeSet { holder: T::AccountId, amount: u128 },
		/// An asset was paused.
		AssetPaused { asset_id: T::AssetId },
		/// An asset was unpaused.
		AssetUnpaused { asset_id: T::AssetId },
		/// A forced transfer was executed by admin.
		ForcedTransfer {
			asset_id: T::AssetId,
			from: T::AccountId,
			to: T::AccountId,
		},
		/// Jurisdiction rules were updated for an asset.
		JurisdictionRulesSet {
			asset_id: T::AssetId,
			allowed_countries: BoundedVec<u16, T::MaxCountriesPerAsset>,
		},
	}

	// -----------------------------------------------------------------------
	// Errors
	// -----------------------------------------------------------------------

	#[pallet::error]
	pub enum Error<T> {
		/// Caller is not a trusted issuer.
		NotATrustedIssuer,
		/// Issuer is suspended - cannot issue new credentials.
		IssuerSuspended,
		/// Issuer already registered.
		IssuerAlreadyRegistered,
		/// Issuer not found.
		IssuerNotFound,
		/// Holder has no credential registered.
		NoCredentialFound,
		/// Credential has been revoked.
		CredentialRevoked,
		/// Credential has expired.
		CredentialExpired,
		/// Sender is not KYC verified.
		SenderNotVerified,
		/// Receiver is not KYC verified.
		ReceiverNotVerified,
		/// Sender's KYC issuer is suspended.
		SenderIssuerSuspended,
		/// Receiver's KYC issuer is suspended.
		ReceiverIssuerSuspended,
		/// Sender address is frozen.
		SenderFrozen,
		/// Receiver address is frozen.
		ReceiverFrozen,
		/// Asset is paused - all transfers blocked.
		AssetIsPaused,
		/// Receiver's country is not allowed for this asset.
		JurisdictionNotAllowed,
		/// Insufficient unfrozen balance (partial freeze).
		InsufficientUnfrozenBalance,
	}

	// -----------------------------------------------------------------------
	// Extrinsics
	// -----------------------------------------------------------------------

	#[pallet::call]
	impl<T: Config> Pallet<T> {

		// ── Issuer management ──────────────────────────────────────────────

		/// Register a trusted KYC issuer.
		///
		/// Used for bootstrap or manual override. In steady state, issuers
		/// are added/updated by the DeDi relayer via update_issuer_status.
		///
		/// Emits [Event::TrustedIssuerAdded].
		#[pallet::call_index(0)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn add_trusted_issuer(
			origin: OriginFor<T>,
			issuer: T::AccountId,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			ensure!(
				TrustedIssuers::<T>::get(&issuer).is_none(),
				Error::<T>::IssuerAlreadyRegistered
			);
			TrustedIssuers::<T>::insert(&issuer, IssuerStatus::Active);
			Self::deposit_event(Event::TrustedIssuerAdded { issuer });
			Ok(())
		}

		/// Remove a trusted KYC issuer entirely.
		///
		/// All credentials issued by this issuer immediately fail
		/// can_transfer(). Prefer update_issuer_status(Suspended)
		/// for temporary suspension without removing the record.
		///
		/// Emits [Event::TrustedIssuerRemoved].
		#[pallet::call_index(1)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn remove_trusted_issuer(
			origin: OriginFor<T>,
			issuer: T::AccountId,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			ensure!(
				TrustedIssuers::<T>::get(&issuer).is_some(),
				Error::<T>::IssuerNotFound
			);
			TrustedIssuers::<T>::remove(&issuer);
			Self::deposit_event(Event::TrustedIssuerRemoved { issuer });
			Ok(())
		}

		/// Update an issuer's status.
		///
		/// This is the primary DeDi integration point. The relayer service
		/// subscribes to DeDi Watch on each issuer's record. When DeDi fires
		/// a notification (issuer status changed), the relayer calls this
		/// extrinsic to propagate the change on-chain instantly.
		///
		/// Setting Suspended immediately blocks every credential that
		/// issuer has ever issued - no per-credential revocation needed.
		///
		/// Emits [Event::IssuerStatusUpdated].
		#[pallet::call_index(2)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn update_issuer_status(
			origin: OriginFor<T>,
			issuer: T::AccountId,
			status: IssuerStatus,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			ensure!(
				TrustedIssuers::<T>::get(&issuer).is_some(),
				Error::<T>::IssuerNotFound
			);
			TrustedIssuers::<T>::insert(&issuer, status.clone());
			Self::deposit_event(Event::IssuerStatusUpdated { issuer, status });
			Ok(())
		}

		// ── Credential management ──────────────────────────────────────────

		/// Register a KYC credential for a holder.
		///
		/// Caller must be an Active trusted issuer.
		/// credential_hash is the hash of the off-chain KYC document.
		/// country is the holder's ISO 3166-1 numeric country code (India = 356).
		///
		/// Maps to ERC-3643's IdentityRegistry.registerIdentity().
		///
		/// Emits [Event::CredentialRegistered].
		#[pallet::call_index(3)]
		#[pallet::weight(Weight::from_parts(20_000, 0))]
		pub fn register_credential(
			origin: OriginFor<T>,
			holder: T::AccountId,
			credential_hash: [u8; 32],
			country: u16,
			expires_at: Option<BlockNumberFor<T>>,
		) -> DispatchResult {
			let issuer = ensure_signed(origin)?;

			match TrustedIssuers::<T>::get(&issuer) {
				Some(IssuerStatus::Active) => {},
				Some(IssuerStatus::Suspended) =>
					return Err(Error::<T>::IssuerSuspended.into()),
				None => return Err(Error::<T>::NotATrustedIssuer.into()),
			}

			HolderCredential::<T>::insert(
				&holder,
				CredentialOf {
					credential_hash,
					issuer: issuer.clone(),
					expires_at,
					revoked: false,
				},
			);
			HolderCountry::<T>::insert(&holder, country);

			Self::deposit_event(Event::CredentialRegistered {
				holder,
				issuer,
				country,
				credential_hash,
			});
			Ok(())
		}

		/// Revoke a holder's KYC credential.
		///
		/// Callable by any known issuer (Active or Suspended) - allows
		/// cleanup even after the issuer is suspended.
		///
		/// Emits [Event::CredentialRevoked].
		#[pallet::call_index(4)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn revoke_credential(
			origin: OriginFor<T>,
			holder: T::AccountId,
		) -> DispatchResult {
			let issuer = ensure_signed(origin)?;
			ensure!(
				TrustedIssuers::<T>::get(&issuer).is_some(),
				Error::<T>::NotATrustedIssuer
			);

			HolderCredential::<T>::try_mutate(&holder, |maybe_cred| {
				let cred = maybe_cred.as_mut().ok_or(Error::<T>::NoCredentialFound)?;
				cred.revoked = true;
				Ok::<_, DispatchError>(())
			})?;

			Self::deposit_event(Event::CredentialRevoked { holder, issuer });
			Ok(())
		}

		// ── Freeze management ──────────────────────────────────────────────

		/// Freeze or unfreeze a holder's address entirely.
		///
		/// When frozen, the holder cannot send or receive any transfer.
		/// Maps to ERC-3643's setAddressFrozen.
		///
		/// Emits [Event::AddressFreezeSet].
		#[pallet::call_index(5)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn set_address_frozen(
			origin: OriginFor<T>,
			holder: T::AccountId,
			frozen: bool,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			FrozenHolders::<T>::insert(&holder, frozen);
			Self::deposit_event(Event::AddressFreezeSet { holder, frozen });
			Ok(())
		}

		/// Freeze a specific amount of tokens for a holder.
		///
		/// The frozen amount is advisory - it is read by pallet-asset to
		/// ensure balance - frozen >= transfer_amount before executing.
		/// Maps to ERC-3643's freezePartialTokens.
		///
		/// Emits [Event::PartialFreezeSet].
		#[pallet::call_index(6)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn freeze_partial(
			origin: OriginFor<T>,
			holder: T::AccountId,
			amount: u128,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			let current = PartialFreeze::<T>::get(&holder);
			let new_amount = current.saturating_add(amount);
			PartialFreeze::<T>::insert(&holder, new_amount);
			Self::deposit_event(Event::PartialFreezeSet { holder, amount: new_amount });
			Ok(())
		}

		/// Reduce the partially frozen amount for a holder.
		///
		/// Maps to ERC-3643's unfreezePartialTokens.
		///
		/// Emits [Event::PartialFreezeSet].
		#[pallet::call_index(7)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn unfreeze_partial(
			origin: OriginFor<T>,
			holder: T::AccountId,
			amount: u128,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			let current = PartialFreeze::<T>::get(&holder);
			let new_amount = current.saturating_sub(amount);
			PartialFreeze::<T>::insert(&holder, new_amount);
			Self::deposit_event(Event::PartialFreezeSet { holder, amount: new_amount });
			Ok(())
		}

		// ── Asset controls ─────────────────────────────────────────────────

		/// Pause all transfers of an asset.
		///
		/// Emergency mechanism - blocks every transfer regardless of KYC.
		/// Maps to ERC-3643's pause().
		///
		/// Emits [Event::AssetPaused].
		#[pallet::call_index(8)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn pause_asset(
			origin: OriginFor<T>,
			asset_id: T::AssetId,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			AssetPaused::<T>::insert(&asset_id, true);
			Self::deposit_event(Event::AssetPaused { asset_id });
			Ok(())
		}

		/// Unpause an asset, restoring normal transfer rules.
		///
		/// Maps to ERC-3643's unpause().
		///
		/// Emits [Event::AssetUnpaused].
		#[pallet::call_index(9)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn unpause_asset(
			origin: OriginFor<T>,
			asset_id: T::AssetId,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			AssetPaused::<T>::insert(&asset_id, false);
			Self::deposit_event(Event::AssetUnpaused { asset_id });
			Ok(())
		}

		/// Execute a forced transfer, bypassing freeze and KYC checks on sender.
		///
		/// Used for court-ordered transfers, insolvency, or legal recovery.
		/// Only the receiver KYC and jurisdiction checks still apply.
		///
		/// Note: this extrinsic records the intent. The actual asset movement
		/// must be executed via pallet-asset with AdminOrigin bypass.
		///
		/// Maps to ERC-3643's forcedTransfer.
		///
		/// Emits [Event::ForcedTransfer].
		#[pallet::call_index(10)]
		#[pallet::weight(Weight::from_parts(20_000, 0))]
		pub fn force_transfer(
			origin: OriginFor<T>,
			asset_id: T::AssetId,
			from: T::AccountId,
			to: T::AccountId,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;

			// For forced transfers: only check receiver eligibility.
			// Sender-side checks (freeze, credential) are bypassed by design.
			Self::check_receiver(&asset_id, &to)?;

			Self::deposit_event(Event::ForcedTransfer { asset_id, from, to });
			Ok(())
		}

		// ── Jurisdiction rules ─────────────────────────────────────────────

		/// Set allowed country codes for an asset.
		///
		/// When non-empty, only holders with a country code in this list
		/// can receive transfers. Empty list = all countries allowed.
		///
		/// Example: [356] restricts to Indian residents only, enabling
		/// FEMA compliance for agricultural land tokenization.
		///
		/// Emits [Event::JurisdictionRulesSet].
		#[pallet::call_index(11)]
		#[pallet::weight(Weight::from_parts(10_000, 0))]
		pub fn set_jurisdiction_rules(
			origin: OriginFor<T>,
			asset_id: T::AssetId,
			allowed_countries: BoundedVec<u16, T::MaxCountriesPerAsset>,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			JurisdictionRules::<T>::insert(&asset_id, allowed_countries.clone());
			Self::deposit_event(Event::JurisdictionRulesSet {
				asset_id,
				allowed_countries,
			});
			Ok(())
		}
	}

	// -----------------------------------------------------------------------
	// Internal helpers
	// -----------------------------------------------------------------------

	impl<T: Config> Pallet<T> {
		/// Validate a single party's credential - shared logic for sender and receiver.
		fn check_credential(
			account: &T::AccountId,
			is_sender: bool,
		) -> DispatchResult {
			let cred = HolderCredential::<T>::get(account).ok_or(
				if is_sender {
					Error::<T>::SenderNotVerified
				} else {
					Error::<T>::ReceiverNotVerified
				},
			)?;

			ensure!(!cred.revoked, Error::<T>::CredentialRevoked);

			if let Some(expiry) = cred.expires_at {
				let now = frame_system::Pallet::<T>::block_number();
				ensure!(now < expiry, Error::<T>::CredentialExpired);
			}

			match TrustedIssuers::<T>::get(&cred.issuer) {
				Some(IssuerStatus::Active) => {},
				Some(IssuerStatus::Suspended) => return Err(
					if is_sender {
						Error::<T>::SenderIssuerSuspended.into()
					} else {
						Error::<T>::ReceiverIssuerSuspended.into()
					}
				),
				None => return Err(
					if is_sender {
						Error::<T>::SenderNotVerified.into()
					} else {
						Error::<T>::ReceiverNotVerified.into()
					}
				),
			}

			Ok(())
		}

		/// Check only the receiver side - used by force_transfer.
		fn check_receiver(
			asset_id: &T::AssetId,
			to: &T::AccountId,
		) -> DispatchResult {
			ensure!(!FrozenHolders::<T>::get(to), Error::<T>::ReceiverFrozen);
			Self::check_credential(to, false)?;
			Self::check_jurisdiction(asset_id, to)?;
			Ok(())
		}

		/// Check jurisdiction rules for the receiver.
		fn check_jurisdiction(
			asset_id: &T::AssetId,
			to: &T::AccountId,
		) -> DispatchResult {
			let rules = JurisdictionRules::<T>::get(asset_id);
			if rules.is_empty() {
				return Ok(()); // No restriction
			}
			let country = HolderCountry::<T>::get(to)
				.ok_or(Error::<T>::JurisdictionNotAllowed)?;
			ensure!(
				rules.contains(&country),
				Error::<T>::JurisdictionNotAllowed
			);
			Ok(())
		}
	}

	// -----------------------------------------------------------------------
	// Public compliance interface
	// -----------------------------------------------------------------------

	impl<T: Config> Pallet<T> {
		/// Full 10-step compliance check before any transfer.
		///
		/// Call this from pallet-asset before executing a transfer:
		/// ignore
		/// pallet_rwa::Pallet::<T>::can_transfer(&asset_id, &from, &to)?;
		/// 
		///
		/// Steps:
		/// 1.  Asset not paused
		/// 2.  Sender not address-frozen
		/// 3.  Receiver not address-frozen
		/// 4.  Sender has a credential
		/// 5.  Receiver has a credential
		/// 6.  Sender credential not revoked or expired
		/// 7.  Receiver credential not revoked or expired
		/// 8.  Sender's issuer still Active in DeDi
		/// 9.  Receiver's issuer still Active in DeDi
		/// 10. Receiver's country is allowed for this asset
		pub fn can_transfer(
			asset_id: &T::AssetId,
			from: &T::AccountId,
			to: &T::AccountId,
		) -> DispatchResult {
			// 1. Asset paused?
			ensure!(!AssetPaused::<T>::get(asset_id), Error::<T>::AssetIsPaused);

			// 2. Sender frozen?
			ensure!(!FrozenHolders::<T>::get(from), Error::<T>::SenderFrozen);

			// 3. Receiver frozen?
			ensure!(!FrozenHolders::<T>::get(to), Error::<T>::ReceiverFrozen);

			// 4-8. Sender credential + issuer check
			Self::check_credential(from, true)?;

			// 5-9. Receiver credential + issuer check
			Self::check_credential(to, false)?;

			// 10. Jurisdiction
			Self::check_jurisdiction(asset_id, to)?;

			Ok(())
		}

		/// Returns the amount of tokens frozen for a holder.
		///
		/// pallet-asset reads this to enforce:
		/// available_balance = total_balance - frozen_amount
		pub fn frozen_amount(holder: &T::AccountId) -> u128 {
			PartialFreeze::<T>::get(holder)
		}

		/// Returns true if the holder is address-frozen.
		pub fn is_address_frozen(holder: &T::AccountId) -> bool {
			FrozenHolders::<T>::get(holder)
		}

		/// Returns true if the asset is paused.
		pub fn is_asset_paused(asset_id: &T::AssetId) -> bool {
			AssetPaused::<T>::get(asset_id)
		}

		/// Returns true if the holder passes the full compliance check
		/// as a receiver (used by mint operations).
		pub fn is_verified_receiver(
			asset_id: &T::AssetId,
			to: &T::AccountId,
		) -> bool {
			Self::check_receiver(asset_id, to).is_ok()
		}
	}
}