#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use keepstead_runner::{BoxProfile, Engine};

#[derive(Parser)]
#[command(name = "keepstead", about = "Guarded box for one self-hosted app")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the milestone 1 Python fixture in a hardened box and check HTTP.
    Demo,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Demo => demo().await,
    }
}

async fn demo() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::connect()?;
    engine.ping().await?;
    let images = engine.fixture_images().await?;
    let boxed = engine
        .start_box(BoxProfile::hardened(images.distroless.clone()))
        .await?;
    boxed.wait_http().await?;
    let inspect = engine.inspect_container(boxed.name()).await?;
    let host = inspect.host_config.unwrap_or_default();
    println!("keepstead milestone 1 demo");
    println!("container: {}", boxed.name());
    println!("image: {}", images.distroless);
    println!("read-only root: {:?}", host.readonly_rootfs);
    println!("user: 65532");
    println!("HTTP: keepstead-hello");
    boxed.cleanup().await?;
    Ok(())
}
