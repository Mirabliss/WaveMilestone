use soroban_sdk::{contractclient, contracterror, contracttype, Address, BytesN, Env};

// ─────────────────────────────────────────────────────────────
// Data Structures
// ─────────────────────────────────────────────────────────────

/// Core escrow pool representing a funded milestone.
///
/// Stored in **Instance** storage for the contract's lifetime.
///
/// # Trust Assumptions
/// - `guard_contract`: Address of the WaveGuard registry consulted for all
///   maintainer-privileged operations.  This value is immutable after pool
///   creation.  A compromised WaveGuard contract at this address can grant
///   arbitrary maintainer status and drain the pool.
/// - `maintainer`: The original pool creator.  Used as the sole authorized
///   caller for `clawback_expired_funds` (direct address equality — WaveGuard
///   is NOT re-checked on clawback to isolate the clawback path from a
///   potential WaveGuard compromise).
/// - `asset`: Must be a trusted Stellar Asset Contract (SAC).  A malicious
///   token could re-enter this contract during `transfer` calls or silently
///   fail, leaving pool accounting out of sync with actual token balances.
#[contracttype]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MilestonePool {
    pub guard_contract: Address,
    pub asset: Address,
    pub total_funds: u128,
    pub allocated_funds: u128,
    pub expiry: u64,
    pub maintainer: Address,
}

impl MilestonePool {
    /// Returns the unallocated amount remaining in the pool.
    ///
    /// Uses saturating subtraction to guard against any accounting
    /// inconsistency that would otherwise cause an underflow panic.
    #[must_use]
    pub fn remaining_balance(&self) -> u128 {
        self.total_funds.saturating_sub(self.allocated_funds)
    }
}

/// Individual issue bounty claim record.
///
/// # Storage Tier: Persistent
///
/// `IssueClaim` entries are stored under [`DataKey::IssueClaim`] in
/// **Persistent** storage (`env.storage().persistent()`).
///
/// ## Why not Temporary storage?
///
/// Soroban's **Temporary** storage is pruned once its TTL (time-to-live)
/// ledger sequence expires.  After pruning, `env.storage().temporary().get(…)`
/// returns `None` for the key — indistinguishable from a key that was never
/// written.  If claim records were kept in Temporary storage, the
/// duplicate-claim guard would silently pass for any expired entry, allowing a
/// maintainer to release the same bounty a second time once the TTL elapsed.
/// This was **security finding CM-01** and has been fixed by using Persistent
/// storage exclusively for claim records.
///
/// ## TTL management
///
/// Persistent entries also carry a TTL, but unlike Temporary entries they are
/// never silently dropped — they become "archived" when their TTL lapses and
/// can be restored via state-expiry bump operations.  The contract does not
/// explicitly bump claim TTLs; operators running long-lived pools should
/// periodically extend the TTL of claim entries to prevent archival.
///
/// ## Migration note (TMP-02)
///
/// Claim entries written before the CM-01 fix lived in Temporary storage.
/// Those entries may have already expired.  Any off-chain indexer or
/// front-end querying claim state via `is_claimed` or `get_claim_history`
/// should treat a `false`/`None` result on a historical issue ID with
/// caution: the absence of a Persistent record does not definitively prove
/// the issue was never claimed — it may mean the Temporary record expired.
///
/// ## Temporary Storage Leakage Risk (TMP-01)
/// Any future use of Temporary storage for authorization state — such as
/// one-time nonces, session tokens, or flags — is subject to the same
/// expiry-based re-use attack unless the TTL is explicitly managed and
/// checked.  Authorization-critical state MUST use Instance or Persistent
/// storage.
#[contracttype]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueClaim {
    pub issue_id: u32,
    pub developer: Address,
    pub payment_amount: u128,
    pub completed: bool,
}

// ─────────────────────────────────────────────────────────────
// Storage Keys
// ─────────────────────────────────────────────────────────────

#[contracttype]
pub enum DataKey {
    /// Singleton — the active milestone pool (Instance storage)
    Pool,
    /// Per-issue claim under a specific repository (Persistent storage)
    ///
    /// Key: `(repo_hash: BytesN<32>, issue_id: u32)`
    ///
    /// # Storage tier
    /// MUST be read/written via `env.storage().persistent()`.
    ///
    /// Using `env.storage().temporary()` for this key makes the
    /// duplicate-claim guard bypassable: once the Temporary TTL lapses the
    /// entry is pruned and `get()` returns `None`, which the guard
    /// interprets as "unclaimed".  See [`IssueClaim`] and security finding
    /// CM-01 in `lib.rs` for the full analysis.
    IssueClaim(BytesN<32>, u32),
}

// ─────────────────────────────────────────────────────────────
// Error Enum
// ─────────────────────────────────────────────────────────────

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    PoolNotFound = 1,
    PoolNotExpired = 2,
    BountyAlreadyClaimed = 3,
    InsufficientPoolBalance = 4,
    UnauthorizedMaintainer = 5,
    UnauthorizedCaller = 6,
    NoFundsToClawback = 7,
    TransferFailed = 8,
    InvalidAmount = 9,
    ExpiryInPast = 10,
    InvalidDeveloper = 11,
}

// ─────────────────────────────────────────────────────────────
// Cross-Contract Interfaces
// ─────────────────────────────────────────────────────────────

/// WaveGuard identity registry interface.
///
/// Verifies that an address is an authorized maintainer.
///
/// # Trust Assumption
/// The contract at this address is the single point of authority for
/// maintainer identity.  All maintainer-privileged calls (`create_milestone_pool`,
/// `release_issue_bounty`) rely on the truthfulness of `is_maintainer`.
/// Deployers must ensure WaveGuard is not upgradeable by an untrusted party.
#[contractclient(name = "WaveGuardClient")]
pub trait WaveGuardInterface {
    fn is_maintainer(env: Env, address: Address) -> bool;
}

/// Standard Stellar Asset Contract (SAC) token interface.
///
/// # Trust Assumption
/// The token at `pool.asset` is trusted to:
/// - Execute transfers atomically without re-entering this contract.
/// - Report accurate balances.
/// - Not silently absorb or lose funds during transfer.
///
/// Deployment must use only verified SAC instances.
#[contractclient(name = "TokenClient")]
pub trait TokenInterface {
    fn transfer(env: Env, from: Address, to: Address, amount: u128);
    fn balance(env: Env, id: Address) -> u128;
}
