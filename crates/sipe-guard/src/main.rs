use clap::{Parser, Subcommand};
use sipe_guard::server::build_router;
use sipe_guard::{GuardConfig, SipeGuardEngine};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(
    name = "sipe-guard",
    version,
    about = "Fail-closed SIPE §5.2 hardening proxy"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the local HTTP/MCP guard proxy.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
        #[arg(long)]
        origin_a: String,
        #[arg(long)]
        origin_b: String,
        #[arg(long, value_delimiter = ',')]
        allow_egress: Vec<String>,
        #[arg(long)]
        signing_pubkey_hex: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            bind,
            origin_a,
            origin_b,
            allow_egress,
            signing_pubkey_hex,
        } => {
            let engine = SipeGuardEngine::new(GuardConfig {
                origin_a_authority: origin_a,
                origin_b_authority: origin_b,
                allowed_egress_authorities: allow_egress,
                signing_pubkey_hex,
            });
            let listener = TcpListener::bind(&bind).await?;
            let local_addr = listener.local_addr()?;
            println!("SIPE_GUARD_READY http://{local_addr}");
            axum::serve(listener, build_router(engine)).await?;
        }
    }
    Ok(())
}
