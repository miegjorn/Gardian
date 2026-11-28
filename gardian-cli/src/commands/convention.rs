use clap::Subcommand;
use gardian_core::convention::CapabilityConvention;

#[derive(Subcommand)]
pub enum ConventionCommands {
    List,
    Check { capability: String },
}

pub async fn run(cmd: ConventionCommands) -> anyhow::Result<()> {
    let path = std::path::Path::new("conventions/capabilities.yaml");
    let convention = CapabilityConvention::from_file(path)?;
    match cmd {
        ConventionCommands::List => {
            for (id, def) in convention.all() {
                println!(
                    "{:30} scope={:8} secrets={}",
                    id,
                    def.scope,
                    def.secrets.join(", ")
                );
            }
        }
        ConventionCommands::Check { capability } => match convention.get(&capability) {
            Some(def) => println!("ok {} -> {:?}", capability, def.secrets),
            None => println!("x capability '{}' not found in conventions", capability),
        },
    }
    Ok(())
}
