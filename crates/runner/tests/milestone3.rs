use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use vaulte_runner::{
    Engine, GuardConfig, TEST_KEY, approve_learned, deploy, load_running, review_text, rollback,
    run_test, stop_running,
};

fn state_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    Engine::workspace_root()
        .join("target")
        .join("m3-state")
        .join(format!("{nanos}"))
}

async fn engine() -> Engine {
    let engine = Engine::connect().unwrap();
    engine.ping().await.unwrap();
    engine.fixture_guard_images().await.unwrap();
    engine
}

async fn cleanup(engine: &Engine, dir: &Path) {
    if let Ok(running) = load_running(dir) {
        stop_running(engine, &running).await;
    }
}

#[tokio::test]
async fn review_lists_new_destinations_first_and_does_not_hide_them() {
    let engine = engine().await;
    let dir = state_dir();
    run_test(&engine, &dir, "v1").await.unwrap();
    let text = review_text(&dir).unwrap();
    let new_at = text.find("New outside destinations:").unwrap();
    let approved_at = text.find("Already approved destinations:").unwrap();
    assert!(new_at < approved_at);
    assert!(
        text.contains("example.com:80"),
        "summary hid a destination: {text}"
    );
    assert!(text.contains("Nothing learned is allowed until you approve it."));
    assert!(text.contains("Code changed: yes"));
    assert!(text.contains("cannot simulate the real certificate"));
}

#[tokio::test]
async fn a1_deploy_without_approval_fails() {
    let engine = engine().await;
    let dir = state_dir();
    run_test(&engine, &dir, "v1").await.unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(err.contains("missing") || err.contains("approved"), "{err}");
}

#[tokio::test]
async fn a1_control_deploy_works_after_approval() {
    let engine = engine().await;
    let dir = state_dir();
    let test = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    let digest = engine.container_image_id(&running.app).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(digest, test.digest);
}

#[tokio::test]
async fn a2_learned_destination_is_blocked_until_approved() {
    let engine = engine().await;
    let dir = state_dir();
    let test = run_test(&engine, &dir, "v1").await.unwrap();
    let boxed = engine
        .start_guarded(test.digest.clone(), GuardConfig::enforce(Vec::new()))
        .await
        .unwrap();
    let result = boxed
        .app
        .python(
            r#"
import os, urllib.request
proxy = os.environ["HTTP_PROXY"]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
try:
    opener.open("http://example.com/", timeout=5)
    print("ALLOWED")
except Exception as e:
    print(type(e).__name__, e)
"#,
        )
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        !result.combined().contains("ALLOWED"),
        "learned destination was allowed before approval: {}",
        result.combined()
    );
}

#[tokio::test]
async fn a2_control_approved_destination_works_in_production() {
    let engine = engine().await;
    let dir = state_dir();
    let test = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    let result = engine
        .python(
            &running.app,
            r#"
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:8080/touch", timeout=8).read().decode())
"#,
        )
        .await
        .unwrap();
    cleanup(&engine, &dir).await;
    assert!(
        result.combined().contains("ok http://example.com/"),
        "approved destination failed: {}",
        result.combined()
    );
}

#[tokio::test]
async fn a3_unapproved_new_digest_cannot_deploy_and_old_keeps_running() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    let first = deploy(&engine, &dir).await.unwrap();
    let v2 = run_test(&engine, &dir, "v2").await.unwrap();
    assert_ne!(v1.digest, v2.digest);
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    let still = engine.container_running(&first.app).await.unwrap();
    let digest = engine.container_image_id(&first.app).await.unwrap();
    cleanup(&engine, &dir).await;
    assert!(err.contains("not approved"), "{err}");
    assert!(still, "old version stopped after failed deploy");
    assert_eq!(digest, v1.digest);
}

#[tokio::test]
async fn a3_control_new_digest_deploys_after_new_approval() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    deploy(&engine, &dir).await.unwrap();
    let v2 = run_test(&engine, &dir, "v2").await.unwrap();
    approve_learned(&dir, &v2.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, v2.digest);
}

#[tokio::test]
async fn a4_missing_digest_deploy_fails_and_old_keeps_running() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    let first = deploy(&engine, &dir).await.unwrap();
    let mut approved = vaulte_runner::load_approved(&dir).unwrap();
    approved.digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".into();
    std::fs::write(
        dir.join("approved.json"),
        serde_json::to_string_pretty(&approved).unwrap(),
    )
    .unwrap();
    // Keep last-test matching the fake digest so deploy reaches the missing-image check.
    let mut test = vaulte_runner::load_test(&dir).unwrap();
    test.digest = approved.digest.clone();
    std::fs::write(
        dir.join("last-test.json"),
        serde_json::to_string_pretty(&test).unwrap(),
    )
    .unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    let still = engine.container_running(&first.app).await.unwrap();
    cleanup(&engine, &dir).await;
    assert!(err.contains("missing") || err.contains("kept"), "{err}");
    assert!(still, "old version stopped when the new digest was missing");
}

#[tokio::test]
async fn a4_control_present_digest_deploys() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, v1.digest);
}

#[tokio::test]
async fn a5_production_refuses_record_mode() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    let mut approved = vaulte_runner::load_approved(&dir).unwrap();
    approved.mode = "record".into();
    std::fs::write(
        dir.join("approved.json"),
        serde_json::to_string_pretty(&approved).unwrap(),
    )
    .unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(err.contains("record mode"), "{err}");
}

#[tokio::test]
async fn a5_control_production_uses_enforce_mode() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    let approved = approve_learned(&dir, &v1.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(approved.mode, "enforce");
    assert_eq!(running.rule_hash, approved.rule_hash);
}

#[tokio::test]
async fn a6_test_run_uses_fake_data_and_test_key() {
    let engine = engine().await;
    let dir = state_dir();
    let test = run_test(&engine, &dir, "v1").await.unwrap();
    assert!(test.used_test_key && test.fake_data && test.mode == "record");
    let boxed = engine
        .start_guarded_with_env(
            test.digest,
            GuardConfig::record(),
            vec![
                format!("VAULTE_TEST_KEY={TEST_KEY}"),
                "VAULTE_DATA=fake".into(),
            ],
        )
        .await
        .unwrap();
    let inspect = engine.inspect_container(boxed.app.name()).await.unwrap();
    boxed.cleanup().await.ok();
    let env = inspect.config.and_then(|c| c.env).unwrap_or_default();
    assert!(env.iter().any(|item| item.contains(TEST_KEY)));
    assert!(env.iter().any(|item| item == "VAULTE_DATA=fake"));
}

#[tokio::test]
async fn a6_control_production_does_not_receive_the_test_key() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    let inspect = engine.inspect_container(&running.app).await.unwrap();
    cleanup(&engine, &dir).await;
    let env = inspect.config.and_then(|c| c.env).unwrap_or_default();
    assert!(
        env.iter().all(|item| !item.contains(TEST_KEY)),
        "production received the test key: {env:?}"
    );
}

#[tokio::test]
async fn a7_rollback_restores_previous_digest() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    deploy(&engine, &dir).await.unwrap();
    let v2 = run_test(&engine, &dir, "v2").await.unwrap();
    approve_learned(&dir, &v2.digest).unwrap();
    deploy(&engine, &dir).await.unwrap();
    let rolled = rollback(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(rolled.digest, v1.digest);
}

#[tokio::test]
async fn a7_control_without_rollback_keeps_the_new_digest() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    deploy(&engine, &dir).await.unwrap();
    let v2 = run_test(&engine, &dir, "v2").await.unwrap();
    approve_learned(&dir, &v2.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, v2.digest);
}

#[tokio::test]
async fn confirm_refuses_when_the_tested_image_is_already_approved() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    let err = vaulte_runner::confirm_ready(&dir).unwrap_err().to_string();
    assert!(err.contains("already approved"), "{err}");
}

#[tokio::test]
async fn confirm_refuses_when_a_new_destination_appears() {
    let engine = engine().await;
    let dir = state_dir();
    let v1 = run_test(&engine, &dir, "v1").await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    deploy(&engine, &dir).await.unwrap();
    run_test(&engine, &dir, "v2").await.unwrap();
    let err = vaulte_runner::confirm(&engine, &dir)
        .await
        .unwrap_err()
        .to_string();
    let still = load_running(&dir).unwrap();
    cleanup(&engine, &dir).await;
    assert!(err.contains("no new destinations"), "{err}");
    assert_eq!(still.digest, v1.digest);
}

#[tokio::test]
async fn approve_refuses_a_digest_that_was_not_tested() {
    let engine = engine().await;
    let dir = state_dir();
    run_test(&engine, &dir, "v1").await.unwrap();
    let err = approve_learned(&dir, "sha256:deadbeef")
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not match"), "{err}");
}
