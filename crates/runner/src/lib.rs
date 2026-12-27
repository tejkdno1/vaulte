#![forbid(unsafe_code)]

mod approve;
mod backup;
mod buildgate;
mod engine;
mod gate;
mod guarded;
mod https;
mod memory;
mod profile;
mod secrets;
mod view;
mod wireguard;

pub use approve::{
    Approved, Running, TEST_KEY, TestRecord, approve_confirm, approve_keep_rules, approve_learned,
    confirm, confirm_ready, default_state_dir, deploy, load_approved, load_running, load_test,
    load_test_requests, mark_exercised, mark_exercised_from_probe, review_text, rollback, run_test,
    run_test_app, state_dir_for_app, stop_running,
};

pub use backup::{
    backup_app, backup_dest, backup_key_path, restore_app, restore_live, snapshot_matches_live,
};
pub use buildgate::{
    confirm_build_files, consume_build_confirmation, is_build_file, note_agent_build_file,
    note_agent_change, pending_build_text, require_build_files_confirmed,
};
pub use engine::{
    BoxHandle, Engine, EngineError, ExecResult, FixtureImages, ProbeOutcome, Reach, StartedBox,
    copy_build_context,
};
pub use gate::{
    add_override, check_summary, gate_allows, load_check, load_overrides, require_gate,
    run_check_for_test,
};
pub use guarded::{BoxStartOptions, FRONT_HOST_PORT, GuardConfig, GuardedBox};
pub use https::{
    CADDY_IMAGE, HTTPS_HOST_PORT, ca_cert_path, caddy_listen_port, ensure_local_cert,
    https_port_for,
};
pub use memory::{MemoryStore, record_box_approval, record_box_deleted};
pub use profile::{
    BoxProfile, HARDENED_CPU_NANOS, HARDENED_MEMORY_BYTES, HARDENED_PIDS, NetworkKind, RUNTIME_UID,
};
pub use secrets::{
    cleanup_all_stale_runtime_secrets, cleanup_stale_runtime_secrets, delete_secret,
    export_identity, identity_path, inject_runtime_secrets, list_secrets, set_secret,
    wipe_runtime_secrets,
};
pub use vaulte_checks::{CheckReport, Finding, GateDecision, OverrideRecord, Severity};
pub use view::{clear_stale_running, drop_running_record, live_running, status_text, traffic_text};
pub use wireguard::{WG_IMAGE, docker_handshake_check, prepare_wireguard, wg_dir};
