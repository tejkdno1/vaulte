#![forbid(unsafe_code)]

mod approve;
mod backup;
mod engine;
mod gate;
mod guarded;
mod https;
mod profile;
mod secrets;
mod wireguard;

pub use approve::{
    approve_confirm, approve_keep_rules, approve_learned, confirm, confirm_ready, default_state_dir,
    deploy, load_approved, load_running, load_test, review_text, rollback, run_test, run_test_app,
    state_dir_for_app, stop_running, Approved, Running, TestRecord, TEST_KEY,
};

pub use engine::{
    BoxHandle, Engine, EngineError, ExecResult, FixtureImages, ProbeOutcome, Reach, StartedBox,
};
pub use gate::{
    add_override, check_summary, gate_allows, load_check, load_overrides, require_gate,
    run_check_for_test,
};
pub use guarded::{BoxStartOptions, GuardConfig, GuardedBox, FRONT_HOST_PORT};
pub use https::{ca_cert_path, caddy_listen_port, ensure_local_cert, CADDY_IMAGE, HTTPS_HOST_PORT};
pub use wireguard::{docker_handshake_check, prepare_wireguard, wg_dir, WG_IMAGE};
pub use vaulte_checks::{CheckReport, Finding, GateDecision, OverrideRecord, Severity};
pub use profile::{
    BoxProfile, NetworkKind, HARDENED_CPU_NANOS, HARDENED_MEMORY_BYTES, HARDENED_PIDS, RUNTIME_UID,
};
pub use backup::{
    backup_app, backup_dest, backup_key_path, restore_app, restore_live, snapshot_matches_live,
};
pub use secrets::{
    cleanup_all_stale_runtime_secrets, cleanup_stale_runtime_secrets, delete_secret, export_identity,
    identity_path, inject_runtime_secrets, list_secrets, set_secret, wipe_runtime_secrets,
};
