//! Contract tests for `TokenStore`. The in-memory store always runs; the OpenBao store runs only
//! when `GARDIAN_TEST_BAO_ADDR` (+ `GARDIAN_TEST_BAO_TOKEN`) point at a LOCAL dev-mode OpenBao.

use chrono::{Duration, Utc};
use gardian_core::error::GardianError;
use gardian_core::token_store::{
    MemoryTokenStore, OpenBaoTokenStore, RevokeOutcome, TokenKind, TokenStore,
};
use gardian_core::types::{AgentToken, RootToken, TokenId};

fn root(ttl: i64) -> RootToken {
    RootToken {
        id: TokenId::new(),
        value: format!("root-{}", uuid::Uuid::new_v4()),
        expires_at: Utc::now() + Duration::seconds(ttl),
        scope: "*".into(),
        subject: None,
    }
}

fn agent(ttl: i64) -> AgentToken {
    AgentToken {
        id: TokenId::new(),
        value: format!("agent-{}", uuid::Uuid::new_v4()),
        address: "fondament/app-architect".parse().unwrap(),
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::seconds(ttl),
    }
}

async fn cascade_and_race(store: &dyn TokenStore) {
    let r = root(300);
    store.put_root(&r).await.unwrap();
    let c1 = agent(300);
    let c2 = agent(300);
    store.put_agent(&c1, Some(&r.id)).await.unwrap();
    store.put_agent(&c2, Some(&r.id)).await.unwrap();
    let other_root = root(300);
    store.put_root(&other_root).await.unwrap();
    let unrelated = agent(300);
    store
        .put_agent(&unrelated, Some(&other_root.id))
        .await
        .unwrap();

    assert_eq!(
        store.revoke(&r.id).await.unwrap(),
        RevokeOutcome::Revoked {
            kind: TokenKind::Root,
            cascaded: 2
        }
    );
    assert!(store.get_agent(&c1.value).await.unwrap().is_none());
    assert!(store.get_agent(&c2.value).await.unwrap().is_none());
    assert!(store.get_agent(&unrelated.value).await.unwrap().is_some());

    // A request that fetched the root before revocation cannot mint afterwards.
    let late = agent(300);
    let err = store.put_agent(&late, Some(&r.id)).await.unwrap_err();
    assert!(matches!(err, GardianError::AuthFailed(_)));
    assert!(store.get_agent(&late.value).await.unwrap().is_none());

    store.revoke(&other_root.id).await.unwrap();
    assert!(store.get_agent(&unrelated.value).await.unwrap().is_none());
}

/// Ids that are not UUIDs must never reach a KV path.
async fn hostile_ids(store: &dyn TokenStore) {
    for bad in [
        "../x",
        "a/b",
        "a%2Fb",
        "x?y=1",
        "x#frag",
        "",
        "..",
        "by-id/../by-value",
    ] {
        assert_eq!(
            store.revoke(&TokenId(bad.into())).await.unwrap(),
            RevokeOutcome::NotFound,
            "{bad:?}"
        );
    }
}

async fn contract(store: &dyn TokenStore) {
    // roundtrip
    let r = root(300);
    store.put_root(&r).await.unwrap();
    let got = store
        .get_root(&r.value)
        .await
        .unwrap()
        .expect("root present");
    assert_eq!(got.id, r.id);
    assert_eq!(got.value, r.value);
    assert_eq!(got.scope, "*");
    // a root value is not an agent value
    assert!(store.get_agent(&r.value).await.unwrap().is_none());
    assert!(store.get_root("nope").await.unwrap().is_none());

    let a = agent(300);
    store.put_agent(&a, Some(&r.id)).await.unwrap();
    let got = store
        .get_agent(&a.value)
        .await
        .unwrap()
        .expect("agent present");
    assert_eq!(got.id, a.id);
    assert_eq!(got.address.to_string(), a.address.to_string());
    assert!(store.get_root(&a.value).await.unwrap().is_none());

    // revoke agent
    assert_eq!(
        store.revoke(&a.id).await.unwrap(),
        RevokeOutcome::Revoked {
            kind: TokenKind::Agent,
            cascaded: 0
        }
    );
    assert!(store.get_agent(&a.value).await.unwrap().is_none());
    assert_eq!(
        store.revoke(&a.id).await.unwrap(),
        RevokeOutcome::NotFound,
        "second revoke is a no-op"
    );
    // revoking the agent leaves the root alone
    assert!(store.get_root(&r.value).await.unwrap().is_some());

    // revoke root
    assert_eq!(
        store.revoke(&r.id).await.unwrap(),
        RevokeOutcome::Revoked {
            kind: TokenKind::Root,
            cascaded: 0
        }
    );
    assert!(store.get_root(&r.value).await.unwrap().is_none());
    assert_eq!(
        store.revoke(&TokenId::new()).await.unwrap(),
        RevokeOutcome::NotFound
    );

    cascade_and_race(store).await;
    hostile_ids(store).await;

    // expiry: expired tokens are never returned, and purge removes them
    let old_root = root(-10);
    let old_agent = agent(-10);
    store.put_root(&old_root).await.unwrap();
    store.put_agent(&old_agent, None).await.unwrap();
    let live = agent(300);
    store.put_agent(&live, None).await.unwrap();
    assert!(store.get_root(&old_root.value).await.unwrap().is_none());
    assert!(store.get_agent(&old_agent.value).await.unwrap().is_none());
    store.purge_expired().await.unwrap();
    assert!(store.get_agent(&live.value).await.unwrap().is_some());
    store.revoke(&live.id).await.unwrap();
}

#[tokio::test]
async fn memory_store_contract() {
    contract(&MemoryTokenStore::new()).await;
}

fn bao(prefix: &str) -> Option<OpenBaoTokenStore> {
    let addr = std::env::var("GARDIAN_TEST_BAO_ADDR").ok()?;
    let token = std::env::var("GARDIAN_TEST_BAO_TOKEN").unwrap_or_default();
    Some(OpenBaoTokenStore::new(
        addr,
        token,
        "secret".into(),
        prefix.into(),
    ))
}

#[tokio::test]
async fn openbao_store_contract() {
    let Some(store) = bao(&format!("_gardian-test/{}", uuid::Uuid::new_v4())) else {
        eprintln!("skipped: GARDIAN_TEST_BAO_ADDR not set");
        return;
    };
    store.health_check().await.unwrap();
    contract(&store).await;
}

/// A "restart" is a brand-new store instance on the same prefix: tokens must survive, revocation
/// must survive, and the bearer value must not be readable from OpenBao.
#[tokio::test]
async fn openbao_survives_restart_and_never_stores_value() {
    let prefix = format!("_gardian-test/{}", uuid::Uuid::new_v4());
    let Some(first) = bao(&prefix) else {
        eprintln!("skipped: GARDIAN_TEST_BAO_ADDR not set");
        return;
    };
    let keep = agent(300);
    let kill = agent(300);
    first.put_agent(&keep, None).await.unwrap();
    first.put_agent(&kill, None).await.unwrap();
    first.revoke(&kill.id).await.unwrap();
    drop(first);

    let second = bao(&prefix).unwrap();
    assert!(second.get_agent(&keep.value).await.unwrap().is_some());
    assert!(second.get_agent(&kill.value).await.unwrap().is_none());

    // raw KV scan: the bearer value must appear nowhere under the prefix
    let addr = std::env::var("GARDIAN_TEST_BAO_ADDR").unwrap();
    let tok = std::env::var("GARDIAN_TEST_BAO_TOKEN").unwrap_or_default();
    let c = reqwest::Client::new();
    let list: serde_json::Value = c
        .request(
            reqwest::Method::from_bytes(b"LIST").unwrap(),
            format!("{addr}/v1/secret/metadata/{prefix}/by-value"),
        )
        .header("X-Vault-Token", &tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let keys = list["data"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "only the unrevoked token remains");
    let key = keys[0].as_str().unwrap();
    assert!(!key.contains(&keep.value));
    let rec = c
        .get(format!("{addr}/v1/secret/data/{prefix}/by-value/{key}"))
        .header("X-Vault-Token", &tok)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!rec.contains(&keep.value), "bearer value leaked into KV");

    second.revoke(&keep.id).await.unwrap();
}

/// `by-id` present but its `by-value` record gone → a distinct outcome, not "not found".
#[tokio::test]
async fn openbao_stale_index_is_reported() {
    let prefix = format!("_gardian-test/{}", uuid::Uuid::new_v4());
    let Some(store) = bao(&prefix) else {
        eprintln!("skipped: GARDIAN_TEST_BAO_ADDR not set");
        return;
    };
    let a = agent(300);
    store.put_agent(&a, None).await.unwrap();
    // simulate a prior partial delete: remove only the value record
    let addr = std::env::var("GARDIAN_TEST_BAO_ADDR").unwrap();
    let tok = std::env::var("GARDIAN_TEST_BAO_TOKEN").unwrap_or_default();
    let c = reqwest::Client::new();
    let list: serde_json::Value = c
        .request(
            reqwest::Method::from_bytes(b"LIST").unwrap(),
            format!("{addr}/v1/secret/metadata/{prefix}/by-value"),
        )
        .header("X-Vault-Token", &tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = list["data"]["keys"][0].as_str().unwrap().to_string();
    c.delete(format!("{addr}/v1/secret/metadata/{prefix}/by-value/{key}"))
        .header("X-Vault-Token", &tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        store.revoke(&a.id).await.unwrap(),
        RevokeOutcome::StaleIndex
    );
    assert_eq!(store.revoke(&a.id).await.unwrap(), RevokeOutcome::NotFound);
}

// ── single-use ID tokens (Gardian#29) ────────────────────────────────────────────────────────

fn key() -> String {
    // a replay key is a 64-char hex digest
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

async fn single_use_contract(store: std::sync::Arc<dyn TokenStore>) {
    let future = Utc::now() + Duration::seconds(300);

    // first use wins, every later use is a replay; keys are independent
    let (a, b) = (key(), key());
    assert!(store.consume_id_token(&a, future).await.unwrap());
    assert!(!store.consume_id_token(&a, future).await.unwrap());
    assert!(!store.consume_id_token(&a, future).await.unwrap());
    assert!(store.consume_id_token(&b, future).await.unwrap());

    // atomic: of many concurrent exchanges of one token, exactly one succeeds
    let k = key();
    let handles: Vec<_> = (0..24)
        .map(|_| {
            let (s, k) = (store.clone(), k.clone());
            tokio::spawn(async move { s.consume_id_token(&k, future).await.unwrap() })
        })
        .collect();
    let mut wins = 0;
    for h in handles {
        if h.await.unwrap() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1, "exactly one concurrent use may succeed");

    // retention: entries past their retention time are purged and a purged key is usable again;
    // live entries survive a purge.
    let (old, live) = (key(), key());
    assert!(store
        .consume_id_token(&old, Utc::now() - Duration::seconds(5))
        .await
        .unwrap());
    assert!(store.consume_id_token(&live, future).await.unwrap());
    assert!(store.purge_expired().await.unwrap() >= 1);
    assert!(
        !store.consume_id_token(&live, future).await.unwrap(),
        "live entry survives purge"
    );
    assert!(
        store.consume_id_token(&old, future).await.unwrap(),
        "expired entry was purged"
    );
}

#[tokio::test]
async fn memory_store_single_use() {
    single_use_contract(std::sync::Arc::new(MemoryTokenStore::new())).await;
}

#[tokio::test]
async fn openbao_store_single_use() {
    let Some(store) = bao(&format!("_gardian-test/{}", uuid::Uuid::new_v4())) else {
        eprintln!("skipped: GARDIAN_TEST_BAO_ADDR not set");
        return;
    };
    single_use_contract(std::sync::Arc::new(store)).await;
}

#[tokio::test]
async fn openbao_single_use_survives_restart_and_rejects_hostile_keys() {
    let prefix = format!("_gardian-test/{}", uuid::Uuid::new_v4());
    let Some(first) = bao(&prefix) else {
        eprintln!("skipped: GARDIAN_TEST_BAO_ADDR not set");
        return;
    };
    let k = key();
    let future = Utc::now() + Duration::seconds(300);
    assert!(first.consume_id_token(&k, future).await.unwrap());
    drop(first);
    let second = bao(&prefix).unwrap();
    assert!(
        !second.consume_id_token(&k, future).await.unwrap(),
        "replay across restart"
    );
    for bad in ["../x", "a/b", "short", ""] {
        assert!(
            second.consume_id_token(bad, future).await.is_err(),
            "{bad:?}"
        );
    }
}
