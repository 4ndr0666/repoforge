use clap::{Parser, Subcommand};
use sipe_guard::server::build_router;
use sipe_guard::{GuardConfig, SipeGuardEngine};
use std::net::SocketAddr;
use std::process::ExitCode;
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

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => {
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            bind,
            origin_a,
            origin_b,
            allow_egress,
            signing_pubkey_hex,
        } => {
            if let Ok(addr) = bind.parse::<SocketAddr>() {
                if !addr.ip().is_loopback() {
                    return Err(format!(
                        "refusing non-loopback bind address '{addr}'; bind to 127.0.0.1, [::1], or localhost"
                    )
                    .into());
                }
            }
            let engine = SipeGuardEngine::new(GuardConfig {
                origin_a_authority: origin_a,
                origin_b_authority: origin_b,
                allowed_egress_authorities: allow_egress,
                signing_pubkey_hex,
            });
            let listener = TcpListener::bind(&bind).await?;
            let local_addr = listener.local_addr()?;
            if !local_addr.ip().is_loopback() {
                drop(listener);
                return Err(format!(
                    "refusing non-loopback resolved bind address '{local_addr}'; bind to 127.0.0.1, [::1], or localhost"
                )
                .into());
            }
            println!("SIPE_GUARD_READY http://{local_addr}");
            axum::serve(listener, build_router(engine))
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(err) = run().await {
        eprintln!("sipe-guard error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
