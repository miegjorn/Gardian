mod commands;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "gardian", about = "Gardian credential chain CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Auth {
        #[command(subcommand)]
        action: commands::auth::AuthCommands,
    },
    Token {
        #[command(subcommand)]
        action: commands::token::TokenCommands,
    },
    Check {
        address: String,
    },
    Convention {
        #[command(subcommand)]
        action: commands::convention::ConventionCommands,
    },
    Audit {
        #[command(subcommand)]
        action: commands::audit::AuditCommands,
    },
    List(commands::list::ListArgs),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Auth { action } => commands::auth::run(action).await,
        Commands::Token { action } => commands::token::run(action).await,
        Commands::Check { address } => commands::check::run(address).await,
        Commands::Convention { action } => commands::convention::run(action).await,
        Commands::Audit { action } => commands::audit::run(action).await,
        Commands::List(args) => commands::list::run(args).await,
    }
}
