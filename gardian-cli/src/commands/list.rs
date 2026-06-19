use clap::Args;
use gardian_core::backend::{EnvFileBackend, SecretBackend};
use std::path::PathBuf;

#[derive(Args)]
pub struct ListArgs {
    /// Key prefix to filter by (e.g. "org/project/")
    #[arg(default_value = "")]
    pub prefix: String,

    /// Path to a .env file to list from instead of process environment
    #[arg(long)]
    pub env_file: Option<PathBuf>,
}

pub async fn run(args: ListArgs) -> anyhow::Result<()> {
    let paths = if let Some(path) = args.env_file {
        let backend = EnvFileBackend::new(path);
        backend.list(&args.prefix).await?
    } else {
        // List from process environment (only keys matching prefix, lowercased with / separator)
        let prefix_upper = args.prefix.to_uppercase().replace('/', "_").replace('-', "_");
        std::env::vars()
            .filter(|(k, _)| k.starts_with(&prefix_upper))
            .map(|(k, _)| gardian_core::types::SecretPath(
                k.to_lowercase().replace('_', "/")
            ))
            .collect()
    };

    if paths.is_empty() {
        println!("(no keys found for prefix {:?})", args.prefix);
    } else {
        for p in &paths {
            println!("{}", p.0);
        }
    }
    Ok(())
}
