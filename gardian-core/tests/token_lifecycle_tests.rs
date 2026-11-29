//! Agent tokens outlive the *natural expiry* of the root that issued them; only an explicit
//! revocation of the root cascades (Gardian#42). This is the contract Caissa's minter relies on
//! when it hands out an agent token and lets the root expire instead of revoking it.
//!
//! Memory store always; OpenBao store when `GARDIAN_TEST_BAO_ADDR` (+ `GARDIAN_TEST_BAO_TOKEN`)
//! point at a LOCAL dev-mode OpenBao.

use std::time::Duration as StdDuration;

use chrono::{Duration, Utc};
use gardian_core::token_store::{
    MemoryTokenStore, OpenBaoTokenStore, RevokeOutcome, TokenKind, TokenStore,
};
use gardian_core::types::{AgentToken, RootToken, TokenId};

fn root(ttl_secs: i64) -> RootToken {
    RootToken {
        id: TokenId::new(),
        value: format!("root-{}", uuid::Uuid::new_v4()),
        expires_at: Utc::now() + Duration::seconds(ttl_secs),
        scope: "*".into(),
        subject: None,
    }
}

fn agent(ttl_secs: i64) -> AgentToken {
    AgentToken {
        id: TokenId::new(),
        value: format!("agent-{}", uuid::Uuid::new_v4()),
        address: "occitan/farga-optimizer".parse().unwrap(),
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::seconds(ttl_secs),
    }
}

async fn contract(store: &dyn TokenStore) {
    // --- natural expiry of the root does NOT take its agent tokens with it
    let r = root(2);
    let child = agent(300);
    store.put_root(&r).await.unwrap();
    store.put_agent(&child, Some(&r.id)).await.unwrap();
    assert!(store.get_agent(&child.value).await.unwrap().is_some());

    tokio::time::sleep(StdDuration::from_millis(3200)).await;
    assert!(
        store.get_root(&r.value).await.unwrap().is_none(),
        "the root has expired"
    );
    assert!(
        store.get_agent(&child.value).await.unwrap().is_some(),
        "the agent token must outlive its root's natural expiry"
    );
    // ... and a purge of expired records removes the root, not the child
    store.purge_expired().await.unwrap();
    assert!(
        store.get_agent(&child.value).await.unwrap().is_some(),
        "purge_expired must not remove a live agent token"
    );
    // a new agent token cannot be minted from an expired root
    let late = agent(300);
    assert!(store.put_agent(&late, Some(&r.id)).await.is_err());

    // the surviving token is still revocable by id, and only then does it stop working
    assert_eq!(
        store.revoke(&child.id).await.unwrap(),
        RevokeOutcome::Revoked {
            kind: TokenKind::Agent,
            cascaded: 0
        }
    );
    assert!(store.get_agent(&child.value).await.unwrap().is_none());

    // --- explicit revocation of a live root still cascades
    let r2 = root(300);
    let c2 = agent(300);
    store.put_root(&r2).await.unwrap();
    store.put_agent(&c2, Some(&r2.id)).await.unwrap();
    assert_eq!(
        store.revoke(&r2.id).await.unwrap(),
        RevokeOutcome::Revoked {
            kind: TokenKind::Root,
            cascaded: 1
        }
    );
    assert!(
        store.get_agent(&c2.value).await.unwrap().is_none(),
        "revoking the root cascades"
    );
}

#[tokio::test]
async fn memory_store_agent_tokens_outlive_root_expiry() {
    contract(&MemoryTokenStore::new()).await;
}

#[tokio::test]
async fn openbao_store_agent_tokens_outlive_root_expiry() {
    let (Ok(addr), tok) = (
        std::env::var("GARDIAN_TEST_BAO_ADDR"),
        std::env::var("GARDIAN_TEST_BAO_TOKEN").unwrap_or_default(),
    ) else {
        eprintln!("skipped: GARDIAN_TEST_BAO_ADDR not set");
        return;
    };
    let store = OpenBaoTokenStore::new(
        addr,
        tok,
        "secret".into(),
        format!("_gardian-test/{}", uuid::Uuid::new_v4()),
    );
    contract(&store).await;
}
