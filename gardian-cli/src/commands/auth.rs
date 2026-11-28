use clap::Subcommand;

#[derive(Subcommand)]
pub enum AuthCommands {
    Login,
    Logout,
}

pub async fn run(cmd: AuthCommands) -> anyhow::Result<()> {
    match cmd {
        AuthCommands::Login => println!("gardian auth login: not yet implemented"),
        AuthCommands::Logout => println!("gardian auth logout: not yet implemented"),
    }
    Ok(())
}
