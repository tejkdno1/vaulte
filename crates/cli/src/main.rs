#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use vaulte::run_tui;
use vaulte_ai::{
    AgentMode, AgentRequest, accept_proposal, build_copy, config_from_env, load_proposal,
    preview_text, provider_from_env, run_agent, show_proposal, work_dir,
};
use vaulte_runner::{
    Engine, HTTPS_HOST_PORT, MemoryStore, add_override, approve_keep_rules, approve_learned,
    backup_app, backup_dest, backup_key_path, ca_cert_path, check_summary,
    cleanup_all_stale_runtime_secrets, clear_stale_running, confirm, confirm_build_files,
    default_state_dir, delete_secret, deploy, docker_handshake_check, drop_running_record,
    export_identity, gate_allows, identity_path, list_secrets, live_running, load_test,
    pending_build_text, prepare_wireguard, restore_app, restore_live, review_text, rollback,
    run_check_for_test, run_test, run_test_app, set_secret, snapshot_matches_live,
    state_dir_for_app, status_text, stop_running, wipe_runtime_secrets,
};

#[derive(Parser)]
#[command(name = "vaulte", about = "Guarded box for one self-hosted app")]
struct Cli {
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run Trivy, Semgrep, and settings checks on the tested image.
    Check,
    /// Allow a serious finding for a limited time. Owner only.
    Override {
        #[arg(long)]
        finding: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        expires: String,
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
    /// Build the fixture or a simple Python app folder, then test with fake data.
    Test {
        #[arg(long, default_value = "v1")]
        variant: String,
        /// Folder of a simple Python app. Milestone 4 supports this path.
        #[arg(long)]
        app: Option<PathBuf>,
    },
    /// Show the plain-language summary. New destinations come first.
    Review,
    /// Show agent file changes. Needs --confirm before any build.
    ConfirmBuild {
        #[arg(long, default_value_t = false)]
        confirm: bool,
        /// Short code printed by confirm-build for the diff that was shown.
        #[arg(long)]
        code: Option<String>,
    },
    /// Approve the tested image and keep current rules. No digest to copy.
    Confirm,
    /// Approve the tested digest.
    Approve {
        #[arg(long)]
        digest: String,
        #[arg(long, default_value_t = false)]
        accept_learned: bool,
        /// Approve the new image and keep the previously approved destinations.
        #[arg(long, default_value_t = false)]
        keep_rules: bool,
    },
    /// Start the approved digest with the approved enforce rules.
    Deploy,
    /// Return to the previous approved digest and rules.
    Rollback,
    /// Show what is approved and what is running.
    Status,
    /// Stop the development deploy started by this CLI.
    Stop,
    /// Speak MCP on stdin/stdout so Cursor or Claude Code can connect.
    Mcp,
    /// Ask the helper questions and propose a diff on a copy. Does not deploy.
    Ask {
        #[arg(long)]
        app: PathBuf,
        #[arg(long, default_value = "")]
        intent: String,
        /// Send the previewed copy to the model. Required before the first request.
        #[arg(long, default_value_t = false)]
        confirm_send: bool,
    },
    /// Explain a block or finding. Does not change rules.
    Explain {
        #[arg(long)]
        app: PathBuf,
        #[arg(long, default_value = "")]
        text: String,
        /// Send the previewed copy to the model. Required before the first request.
        #[arg(long, default_value_t = false)]
        confirm_send: bool,
    },
    /// Show the AI proposed diff and apply it only after confirmation. Does not deploy.
    Accept {
        #[arg(long)]
        app: PathBuf,
        /// Apply the proposed diff after you have read it.
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
    /// Store an app secret with age. The value is read from stdin and is not printed.
    SecretSet {
        #[arg(long)]
        app: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// List secret names. Values are not shown.
    SecretList {
        #[arg(long)]
        app: PathBuf,
    },
    /// Delete one encrypted secret. Does not print the value.
    SecretDelete {
        #[arg(long)]
        app: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
    /// Copy the age identity to a path you choose. The key is not printed.
    SecretExportIdentity {
        #[arg(long)]
        app: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Show where the age identity is stored. The key is not printed.
    SecretIdentityPath {
        #[arg(long)]
        app: PathBuf,
    },
    /// Snapshot stopped app data into a restic repository.
    Backup {
        #[arg(long)]
        app: PathBuf,
        /// Restic repository path or URL. Defaults to a local test folder.
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    /// Restore the latest snapshot into a separate folder and verify it.
    Restore {
        #[arg(long)]
        app: PathBuf,
        #[arg(long)]
        dest: Option<PathBuf>,
        /// Empty folder that will receive the restored files. Live data is left untouched.
        #[arg(long)]
        out: PathBuf,
    },
    /// Overwrite live app data from the latest snapshot. Needs --confirm.
    RestoreLive {
        #[arg(long)]
        app: PathBuf,
        #[arg(long)]
        dest: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
    /// Show the backup destination and restic password path. The password is not printed.
    BackupPaths {
        #[arg(long)]
        app: PathBuf,
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    /// Show the local HTTPS test certificate path. The private key is not printed.
    HttpsCaPath {
        #[arg(long)]
        app: PathBuf,
    },
    /// Create WireGuard keys and configs. Does not start a tunnel on this Mac.
    WgPrepare {
        #[arg(long)]
        app: PathBuf,
    },
    /// Handshake WireGuard between two containers. Does not change this Mac's network.
    WgDockerCheck {
        #[arg(long)]
        app: PathBuf,
    },
    /// Show Vaulte memory for one box. Boxes cannot read this.
    Memory,
    /// Set what one box is for. Owner only.
    MemoryPurpose {
        #[arg(long)]
        text: String,
    },
    /// Copy encrypted memory. The keys are not copied.
    MemoryBackup {
        #[arg(long)]
        dest: PathBuf,
    },
    /// Check a memory backup in place. Live memory is left untouched.
    MemoryRestoreCheck {
        #[arg(long)]
        source: PathBuf,
    },
    /// Apply a memory backup. Needs --confirm. Writes a new generation.
    MemoryRestore {
        #[arg(long)]
        source: PathBuf,
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
    /// Record a one-way link. Does not open a path. Needs --confirm.
    MemoryLink {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn resolve_state_dir(cli: &Cli) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(state_dir) = &cli.state_dir {
        return Ok(state_dir.clone());
    }
    let app_for_state = match &cli.command {
        Some(
            Commands::Test { app: Some(app), .. }
            | Commands::SecretSet { app, .. }
            | Commands::SecretList { app }
            | Commands::SecretDelete { app, .. }
            | Commands::SecretExportIdentity { app, .. }
            | Commands::SecretIdentityPath { app }
            | Commands::Backup { app, .. }
            | Commands::Restore { app, .. }
            | Commands::RestoreLive { app, .. }
            | Commands::BackupPaths { app, .. }
            | Commands::HttpsCaPath { app }
            | Commands::WgPrepare { app }
            | Commands::WgDockerCheck { app },
        ) => Some(app),
        _ => None,
    };
    if let Some(app) = app_for_state {
        let state_dir = state_dir_for_app(app);
        let marker = vaulte_runner::Engine::workspace_root()
            .join(".vaulte")
            .join("current-state");
        if let Some(parent) = marker.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&marker, state_dir.to_string_lossy().as_bytes())?;
        return Ok(state_dir);
    }
    let marker = vaulte_runner::Engine::workspace_root()
        .join(".vaulte")
        .join("current-state");
    if let Ok(text) = std::fs::read_to_string(&marker) {
        let path = PathBuf::from(text.trim());
        if !path.as_os_str().is_empty() {
            return Ok(path);
        }
    }
    Ok(default_state_dir())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    cleanup_all_stale_runtime_secrets(&Engine::workspace_root());
    let state_dir = resolve_state_dir(&cli)?;
    vaulte_runner::cleanup_stale_runtime_secrets(&state_dir);
    clear_stale_running(&state_dir);
    let Some(command) = cli.command else {
        run_tui(state_dir).map_err(|err| -> Box<dyn std::error::Error> { err.into() })?;
        return Ok(());
    };
    match command {
        Commands::Check => {
            let test = load_test(&state_dir)?;
            let _report = run_check_for_test(&state_dir, &test, None, None)?;
            print!("{}", check_summary(&state_dir));
            if !gate_allows(&state_dir)? {
                std::process::exit(1);
            }
        }
        Commands::Override {
            finding,
            reason,
            expires,
            confirm,
        } => {
            let record = add_override(&state_dir, &finding, &reason, &expires, confirm)?;
            println!("Override recorded for {}", record.finding_id);
            println!("Expires: {}", record.expires);
            println!("Reason: {}", record.reason);
        }
        Commands::Test { variant, app } => {
            let engine = Engine::connect()?;
            let record = if let Some(app) = app {
                run_test_app(&engine, &state_dir, &app).await?
            } else {
                let marker = Engine::workspace_root()
                    .join(".vaulte")
                    .join("current-state");
                if cli.state_dir.is_none() {
                    if let Some(parent) = marker.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&marker, state_dir.to_string_lossy().as_bytes())?;
                }
                run_test(&engine, &state_dir, &variant).await?
            };
            println!("Test finished.");
            println!("Image: {}", record.digest);
            print!("{}", review_text(&state_dir)?);
        }
        Commands::Review => {
            print!("{}", review_text(&state_dir)?);
        }
        Commands::ConfirmBuild { confirm, code } => {
            print!("{}", pending_build_text(&state_dir)?);
            if confirm {
                let Some(code) = code.filter(|item| !item.is_empty()) else {
                    return Err("confirm needs --code with the short code printed above".into());
                };
                match confirm_build_files(&state_dir, &code) {
                    Ok(()) => {
                        println!("Confirmed build files. The next test may build them.");
                    }
                    Err(err) => {
                        print!("{}", pending_build_text(&state_dir)?);
                        return Err(err.into());
                    }
                }
            } else {
                println!(
                    "No build started. Pass --confirm --code CODE after you have read these files."
                );
            }
        }
        Commands::Confirm => {
            let engine = Engine::connect()?;
            print!("{}", review_text(&state_dir)?);
            match confirm(&engine, &state_dir).await {
                Ok(running) => {
                    println!("Confirmed and deployed {}", running.digest);
                    print_https_url(&state_dir, running.front_port);
                }
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Approve {
            digest,
            accept_learned,
            keep_rules,
        } => {
            let approved = if keep_rules {
                approve_keep_rules(&state_dir, &digest)?
            } else if accept_learned {
                approve_learned(&state_dir, &digest)?
            } else {
                return Err(
                    "approve needs --accept-learned or --keep-rules after you read the review"
                        .into(),
                );
            };
            println!("Approved {}", approved.digest);
            println!("Rules: {}", approved.allow.join(", "));
            println!("Production mode: enforce");
        }
        Commands::Deploy => {
            let engine = Engine::connect()?;
            match deploy(&engine, &state_dir).await {
                Ok(running) => {
                    println!("Deployed {}", running.digest);
                    println!("App container: {}", running.app);
                    print_https_url(&state_dir, running.front_port);
                }
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Rollback => {
            let engine = Engine::connect()?;
            let running = rollback(&engine, &state_dir).await?;
            println!("Rolled back to {}", running.digest);
            print_https_url(&state_dir, running.front_port);
        }
        Commands::Status => {
            print!("{}", status_text(&state_dir));
        }
        Commands::Mcp => {
            vaulte::mcp::run_stdio(state_dir)
                .map_err(|err| -> Box<dyn std::error::Error> { err.into() })?;
        }
        Commands::Memory => {
            let store = MemoryStore::for_box(&state_dir)?;
            let name = state_dir
                .file_name()
                .and_then(|item| item.to_str())
                .unwrap_or("box");
            print!("{}", store.show_box(name)?);
        }
        Commands::MemoryPurpose { text } => {
            let store = MemoryStore::for_box(&state_dir)?;
            let name = state_dir
                .file_name()
                .and_then(|item| item.to_str())
                .unwrap_or("box");
            store.set_purpose(name, &text)?;
            println!("Recorded purpose for {name}");
        }
        Commands::MemoryBackup { dest } => {
            MemoryStore::for_box(&state_dir)?.backup_to(&dest)?;
            println!("Copied encrypted memory to {}", dest.display());
            println!("The memory keys were not copied.");
        }
        Commands::MemoryRestoreCheck { source } => {
            let generation = MemoryStore::for_box(&state_dir)?.verify_side_copy(&source)?;
            println!("Backup generation {generation} checked. Live memory was left untouched.");
        }
        Commands::MemoryRestore { source, confirm } => {
            MemoryStore::for_box(&state_dir)?.restore_from(&source, confirm)?;
            println!("Restored memory as a new generation.");
        }
        Commands::MemoryLink {
            from,
            to,
            port,
            confirm,
        } => {
            MemoryStore::for_box(&state_dir)?.approve_link(&from, &to, port, confirm)?;
            println!("Recorded link {from} -> {to}:{port}");
            println!("No path between boxes is open.");
        }
        Commands::Stop => {
            let engine = Engine::connect()?;
            if let Some(running) = live_running(&state_dir) {
                stop_running(&engine, &running).await;
                drop_running_record(&state_dir);
                wipe_runtime_secrets(&state_dir);
                println!("Stopped {}", running.app);
            } else {
                clear_stale_running(&state_dir);
                wipe_runtime_secrets(&state_dir);
                println!("Nothing running.");
            }
        }
        Commands::SecretSet { name, .. } => {
            let mut value = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut value)?;
            let value = value.trim_end_matches(['\n', '\r']).to_string();
            set_secret(&state_dir, &name, &value)?;
            println!("Stored secret {name}");
            println!("The value is not shown.");
        }
        Commands::SecretList { .. } => {
            let names = list_secrets(&state_dir)?;
            if names.is_empty() {
                println!("Secrets: none");
            } else {
                println!("Secrets:");
                for name in names {
                    println!("- {name}");
                }
            }
            println!("Values are not shown.");
        }
        Commands::SecretDelete { name, confirm, .. } => {
            delete_secret(&state_dir, &name, confirm)?;
            println!("Deleted secret {name}");
            println!("The value is not shown. Redeploy to stop injecting it.");
        }
        Commands::SecretExportIdentity { out, .. } => {
            export_identity(&state_dir, &out)?;
            println!("Copied the age identity to {}", out.display());
            println!("The key is not printed. Keep that copy off this Mac.");
        }
        Commands::SecretIdentityPath { .. } => {
            println!("Age identity: {}", identity_path(&state_dir).display());
            println!("The key is not printed.");
        }
        Commands::Backup { dest, .. } => {
            let snapshot = backup_app(&state_dir, dest.as_deref())?;
            println!("Backup finished.");
            println!("Snapshot: {snapshot}");
            println!(
                "Destination: {}",
                backup_dest(&state_dir, dest.as_deref()).display()
            );
            println!("A local folder on this Mac is for testing only.");
            println!("This local folder is not append-only storage.");
            println!("Keep the restic password and the age identity off this Mac.");
        }
        Commands::Restore { dest, out, .. } => {
            restore_app(&state_dir, dest.as_deref(), &out)?;
            let matches = snapshot_matches_live(&state_dir, &out)?;
            println!("Restored into {}", out.display());
            println!("Live data was left untouched.");
            if matches {
                println!(
                    "Restored files match a fresh consistent copy of the current app data and encrypted secrets."
                );
            } else {
                println!(
                    "Restored files were verified, and they differ from the current live copy."
                );
            }
        }
        Commands::RestoreLive { dest, confirm, .. } => {
            restore_live(&state_dir, dest.as_deref(), confirm)?;
            println!("Live app data was replaced from the latest backup.");
        }
        Commands::BackupPaths { dest, .. } => {
            println!(
                "Backup destination: {}",
                backup_dest(&state_dir, dest.as_deref()).display()
            );
            println!(
                "Restic password file: {}",
                backup_key_path(&state_dir).display()
            );
            println!("Age identity: {}", identity_path(&state_dir).display());
            println!("Passwords and keys are not printed.");
            println!("A local folder on this Mac is for testing only.");
        }
        Commands::HttpsCaPath { .. } => {
            println!("Local test CA: {}", ca_cert_path(&state_dir).display());
            println!("The private key is not printed.");
            println!("This certificate is for localhost testing only.");
        }
        Commands::WgPrepare { .. } => {
            let public = prepare_wireguard(&state_dir)?;
            println!("WireGuard files: {}", public.dir.display());
            println!("Server public key: {}", public.server_public);
            println!("Client public key: {}", public.client_public);
            println!("Private keys are not printed.");
            println!("No tunnel was started on this Mac.");
        }
        Commands::WgDockerCheck { .. } => {
            let message = docker_handshake_check(&state_dir)?;
            println!("{message}");
            println!("Admin still stays on this Mac until a Linux WireGuard path is proven.");
        }
        Commands::Ask {
            app,
            intent,
            confirm_send,
        } => {
            run_ai(app, intent, String::new(), AgentMode::Build, confirm_send)?;
        }
        Commands::Explain {
            app,
            text,
            confirm_send,
        } => {
            let block = if text.is_empty() {
                check_summary(&state_dir)
            } else {
                text
            };
            run_ai(app, String::new(), block, AgentMode::Explain, confirm_send)?;
        }
        Commands::Accept { app, confirm } => {
            let workspace = Engine::workspace_root();
            let proposal = load_proposal(&workspace, &app)?;
            print!("{}", show_proposal(&proposal));
            if !confirm {
                println!("Nothing applied. Re-run with --confirm after you read the diff.");
                return Ok(());
            }
            match accept_proposal(&workspace, &app, true) {
                Ok(_) => {
                    println!("Accepted the proposed diff.");
                    println!("This did not deploy. Test, checks, and approval still apply.");
                }
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(1);
                }
            }
        }
    }
    Ok(())
}

fn run_ai(
    app: PathBuf,
    intent: String,
    block_text: String,
    mode: AgentMode,
    confirm_send: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let workspace = Engine::workspace_root();
    let config = config_from_env();
    let preview = build_copy(&app, &work_dir(&workspace, &app))?;
    print!("{}", preview_text(&preview, &config.summary()));
    if !confirm_send {
        println!("Nothing was sent. Re-run with --confirm-send after you read this preview.");
        return Ok(());
    }
    let (_config, model) = provider_from_env()?;
    let request = AgentRequest {
        workspace,
        app_dir: app,
        intent,
        mode,
        block_text,
    };
    let result = run_agent(&request, model.as_ref(), true)?;
    if let Some(reply) = result.reply {
        if !reply.questions.is_empty() {
            println!("Questions:");
            for question in reply.questions {
                println!("- {question}");
            }
        }
        if !reply.explanation.is_empty() {
            println!("Explanation:");
            println!("{}", reply.explanation);
        }
    }
    if !result.diff.is_empty() {
        println!("Proposed diff on the copy:");
        print!("{}", result.diff);
    }
    println!("The AI cannot approve, deploy, override, or change rules.");
    Ok(())
}

fn print_https_url(state_dir: &std::path::Path, port: u16) {
    let port = if port == 0 { HTTPS_HOST_PORT } else { port };
    println!("Open https://127.0.0.1:{port}");
    println!(
        "Local test certificate: {}",
        ca_cert_path(state_dir).display()
    );
    println!("Browsers will warn until you trust that local CA. curl can use --cacert.");
    println!("This is not a public certificate. A real domain is still needed for that.");
}
