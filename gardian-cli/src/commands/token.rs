use clap::Subcommand;

#[derive(Subcommand)]
pub enum TokenCommands {
    Inspect,
    Issue { address: String },
}

pub async fn run(_cmd: TokenCommands) -> anyhow::Result<()> {
    println!("token commands: not yet implemented");
    Ok(())
}
