mod common;

use common::*;
use wave_milestone::types::Error;

/// A failed `release_issue_bounty` call (e.g. over-allocation, unauthorized
/// caller, zero amount) must NOT create or corrupt a claim record for the
/// target `(repo_hash, issue_id)` pair.  The issue must remain unclaimed so
/// that a valid release attempt can succeed afterwards.

#[test]
fn test_claim_absent_after_over_allocation_failure() {
    let ctx = TestContext::new();
    ctx.fund_pool(DEFAULT_BOUNTY); // pool has exactly DEFAULT_BOUNTY

    // Attempt to release more than the pool holds — must fail.
    let result = ctx.client().try_release_issue_bounty(
        &ctx.maintainer,
        &ctx.repo_hash,
        &1u32,
        &ctx.developer,
        &(DEFAULT_BOUNTY + 1),
    );
    assert_eq!(result.err().unwrap(), Ok(Error::InsufficientPoolBalance));

    // Issue must still be unclaimed.
    assert!(!ctx.client().is_claimed(&ctx.repo_hash, &1u32));

    // A correctly-sized release must now succeed.
    ctx.client().release_issue_bounty(
        &ctx.maintainer,
        &ctx.repo_hash,
        &1u32,
        &ctx.developer,
        &DEFAULT_BOUNTY,
    );
    assert!(ctx.client().is_claimed(&ctx.repo_hash, &1u32));
}

#[test]
fn test_claim_absent_after_unauthorized_failure() {
    let ctx = TestContext::new();
    ctx.fund_pool(DEFAULT_POOL_FUNDS);

    // Stranger is not a registered maintainer — release must fail.
    let result = ctx.client().try_release_issue_bounty(
        &ctx.stranger,
        &ctx.repo_hash,
        &2u32,
        &ctx.developer,
        &DEFAULT_BOUNTY,
    );
    assert_eq!(result.err().unwrap(), Ok(Error::UnauthorizedMaintainer));

    // Issue must remain unclaimed.
    assert!(!ctx.client().is_claimed(&ctx.repo_hash, &2u32));
}

#[test]
fn test_claim_absent_after_zero_amount_failure() {
    let ctx = TestContext::new();
    ctx.fund_pool(DEFAULT_POOL_FUNDS);

    // Zero-amount release must fail.
    let result = ctx.client().try_release_issue_bounty(
        &ctx.maintainer,
        &ctx.repo_hash,
        &3u32,
        &ctx.developer,
        &0u128,
    );
    assert_eq!(result.err().unwrap(), Ok(Error::InvalidAmount));

    // Issue must remain unclaimed.
    assert!(!ctx.client().is_claimed(&ctx.repo_hash, &3u32));
}
