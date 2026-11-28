use clap::Subcommand;

#[derive(Subcommand)]
pub enum AuditCommands {
    Tail,
    Search { agent: String },
}

pub async fn run(_cmd: AuditCommands) -> anyhow::Result<()> {
    println!("audit commands: not yet implemented");
    Ok(())
}
