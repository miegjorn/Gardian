use chrono::Utc;
use gardian_core::audit::{AuditEntry, AuditWriter, FileAuditWriter};
use gardian_core::types::{AuditOutcome, CallerContext, TokenId};
use tempfile::NamedTempFile;

fn sample_entry() -> AuditEntry {
    AuditEntry {
        timestamp: Utc::now(),
        caller: "fondament/app-architect".parse().unwrap(),
        caller_context: CallerContext::Daemon {
            name: "charradissa".into(),
        },
        capability: "jira_access".into(),
        outcome: AuditOutcome::Resolved,
        secret_paths: vec!["acme/org/jira/jira_email".into()],
        token_id: TokenId::new(),
        minted: None,
    }
}

#[tokio::test]
async fn file_writer_appends_jsonl() {
    let f = NamedTempFile::new().unwrap();
    let writer = FileAuditWriter::new(f.path().to_path_buf());
    writer.write(sample_entry()).await.unwrap();
    writer.write(sample_entry()).await.unwrap();
    let content = std::fs::read_to_string(f.path()).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2);
    // each line is valid JSON
    for line in &lines {
        serde_json::from_str::<serde_json::Value>(line).unwrap();
    }
}
