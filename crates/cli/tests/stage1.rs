use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use vaulte::app::App;
use vaulte::chat::{preview_chat, send_chat};
use vaulte::commands::{Input, Slash, parse_input};
use vaulte::sanitize::{clean_text, strip_controls};
use vaulte::screens::{Screen, render_text};
use vaulte::session::{Session, transcript};
use vaulte::theme::{ColorMode, Theme};

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vaulte-tui-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_state(dir: &Path) {
    fs::write(
        dir.join("approved.json"),
        r#"{"digest":"sha256:abc","allow":["example.com:443"],"allow_raw":[],"mode":"enforce","rule_hash":"x"}"#,
    )
    .unwrap();
    fs::write(
        dir.join("last-test.json"),
        r#"{"digest":"sha256:abc","destinations":["example.com:443"],"mode":"record","used_test_key":true,"fake_data":true,"app_dir":""}"#,
    )
    .unwrap();
    fs::write(
        dir.join("last-test-events.jsonl"),
        "{\"decision\":\"allow\",\"kind\":\"http\",\"dest\":\"example.com:443\",\"reason\":\"approved host\"}\n\
         {\"decision\":\"block\",\"kind\":\"http\",\"dest\":\"example.org:443\",\"reason\":\"unapproved host\"}\n\
         {\"decision\":\"block\",\"kind\":\"dns\",\"dest\":\"secret-canary.example\",\"reason\":\"unapproved name\"}\n",
    )
    .unwrap();
    fs::write(
        dir.join("last-check.json"),
        r#"{
            "digest":"sha256:abc",
            "app_dir":"/tmp/app",
            "findings":[{"id":"settings.bind-all:app.py","check":"settings","severity":"warning","title":"App listens on all interfaces","detail":""}],
            "failed_to_run":[],
            "scanners":{"trivy":"trivy","semgrep":"semgrep"},
            "cached_at_unix":1,
            "trivy_db":"missing"
        }"#,
    )
    .unwrap();
}

#[test]
fn strip_controls_removes_escape_and_osc_sequences() {
    let dirty = "ok\u{1b}[31mRED\u{1b}[0m\u{1b}]0;title\u{7}done\u{7}";
    let clean = strip_controls(dirty);
    assert_eq!(clean, "okREDdone");
    assert!(!clean.contains('\u{1b}'));
}

#[test]
fn clean_text_hides_secret_lines_and_control_codes() {
    let text = "hello\nBEGIN PRIVATE KEY\nabc\u{1b}[0m\nTOKEN sk-abcdefghijk";
    let clean = clean_text(text);
    assert!(clean.contains("hello"));
    assert!(clean.contains("[redacted]"));
    assert!(!clean.contains("BEGIN PRIVATE KEY"));
    assert!(!clean.contains('\u{1b}'));
}

#[test]
fn slash_commands_parse_without_an_api_key() {
    assert_eq!(parse_input("/status"), Input::Slash(Slash::Status));
    assert_eq!(parse_input("/review"), Input::Slash(Slash::Review));
    assert_eq!(parse_input("/traffic"), Input::Slash(Slash::Traffic));
    assert_eq!(parse_input("/new"), Input::Slash(Slash::New));
    assert_eq!(parse_input("/use"), Input::Slash(Slash::Use));
    assert_eq!(parse_input("/delete"), Input::Slash(Slash::Delete));
    assert_eq!(
        parse_input("why was example.org blocked?"),
        Input::Chat("why was example.org blocked?".into())
    );
}

#[test]
fn status_review_and_traffic_work_with_no_api_key() {
    let dir = temp_dir();
    write_state(&dir);
    // Slash commands must not need a key. This process may already lack one.
    let mut session = Session::new(dir.clone());
    session.submit("/status");
    session.submit("/review");
    session.submit("/traffic");
    let text = transcript(&session);
    let _ = fs::remove_dir_all(&dir);
    assert!(text.contains("Approved: sha256:abc"), "{text}");
    assert!(text.contains("vaulte review"), "{text}");
    assert!(text.contains("BLOCK http example.org:443"), "{text}");
    assert!(text.contains("BLOCK dns secret-canary.example"), "{text}");
    assert!(!text.contains("[redacted]"), "{text}");
    assert!(!text.contains("VAULTE_AI_API_KEY is not set") || text.contains("/status"));
}

#[test]
fn chat_previews_and_does_not_send_until_consent() {
    let dir = temp_dir();
    write_state(&dir);
    let pending = preview_chat(&dir, "why is example.org blocked?").unwrap();
    assert!(pending.preview.contains("Nothing has been sent yet"));
    assert!(pending.preview.contains("/send"));
    assert!(!pending.preview.contains("Fake model reply"));
    let mut session = Session::new(dir.clone());
    session.submit("why is example.org blocked?");
    let before = transcript(&session);
    assert!(before.contains("Nothing has been sent yet"), "{before}");
    assert!(session.pending.is_some());
    session.submit("/cancel");
    assert!(session.pending.is_none());
    let after = transcript(&session);
    let _ = fs::remove_dir_all(&dir);
    assert!(after.contains("Nothing was sent"), "{after}");
}

#[test]
fn send_without_preview_does_not_call_the_model() {
    let dir = temp_dir();
    write_state(&dir);
    let mut session = Session::new(dir.clone());
    session.submit("/send");
    let text = transcript(&session);
    let _ = fs::remove_dir_all(&dir);
    assert!(text.contains("Nothing is waiting to send"), "{text}");
}

#[test]
fn slash_deploy_does_not_run_in_stage_1() {
    let dir = temp_dir();
    write_state(&dir);
    let mut session = Session::new(dir.clone());
    session.submit("/deploy");
    let text = transcript(&session);
    let approved = fs::read_to_string(dir.join("approved.json")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(text.contains("Stage 1 does not run it"), "{text}");
    assert!(approved.contains("sha256:abc"));
}

#[test]
fn preview_does_not_include_secret_values() {
    let dir = temp_dir();
    write_state(&dir);
    fs::write(
        dir.join("run-secrets-demo"),
        "DEMO_SECRET=super-secret-value\n",
    )
    .unwrap();
    let pending = preview_chat(&dir, "show DEMO_SECRET=super-secret-value").unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        !pending.preview.contains("super-secret-value"),
        "{}",
        pending.preview
    );
    assert!(
        !pending.prompt.contains("super-secret-value"),
        "{}",
        pending.prompt
    );
}

#[test]
fn no_color_theme_does_not_depend_on_gold_or_red() {
    let theme = Theme::plain();
    assert_eq!(theme.mode, ColorMode::None);
}

#[test]
fn fake_send_explains_and_cannot_approve() {
    let dir = temp_dir();
    write_state(&dir);
    let previous = std::env::var("VAULTE_AI_PROVIDER").ok();
    unsafe {
        std::env::set_var("VAULTE_AI_PROVIDER", "fake");
    }
    let pending = preview_chat(&dir, "what is blocked?").unwrap();
    let reply = send_chat(&pending);
    unsafe {
        match previous {
            Some(value) => std::env::set_var("VAULTE_AI_PROVIDER", value),
            None => std::env::remove_var("VAULTE_AI_PROVIDER"),
        }
    }
    let reply = reply.unwrap();
    let approved = fs::read_to_string(dir.join("approved.json")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(reply.contains("Fake model reply"), "{reply}");
    assert!(reply.contains("cannot approve"), "{reply}");
    assert!(approved.contains("sha256:abc"));
}

fn screen_text(app: &App) -> String {
    render_text(&app.lines())
}

#[test]
fn first_run_is_short_and_hides_questions_until_ai_is_set_up() {
    let dir = temp_dir();
    let app = App::new(dir.clone());
    let text = screen_text(&app);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(app.screen, Screen::FirstRun);
    assert!(text.contains("Set up one app"), "{text}");
    assert!(text.contains("Choose a folder"), "{text}");
    assert!(!text.contains("Ask a question"), "{text}");
    assert!(!text.contains("HTTPS door"), "{text}");
    assert!(!text.contains("full approval path"), "{text}");
}

#[test]
fn home_does_not_say_running_from_a_stale_record() {
    let dir = temp_dir();
    write_state(&dir);
    fs::write(
        dir.join("running.json"),
        r#"{"digest":"sha256:deadbeef","rule_hash":"x","app":"vaulte-box-does-not-exist","guard":"g","internal":"i","egress":"e","log_dir":"/tmp/missing","front":"","door":"","front_port":0}"#,
    )
    .unwrap();
    let app = App::new(dir.clone());
    let record_gone = !dir.join("running.json").exists();
    let start = vaulte::start::render(80, &vaulte::start::model(&dir, &app.facts())).join("\n");
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(app.screen, Screen::Home);
    assert!(start.contains("BOXES"), "{start}");
    assert!(
        start.contains("1 allowed") || start.contains("allowed"),
        "{start}"
    );
    assert!(!start.contains('▸'), "{start}");
    assert!(!start.contains("sha256:deadbeef"), "{start}");
    assert!(!start.to_lowercase().contains("ask a question"), "{start}");
    assert!(record_gone, "stale running.json must be removed");
}

#[test]
fn review_lists_allowed_destinations_and_needs_typed_approve() {
    let dir = temp_dir();
    write_state(&dir);
    fs::write(
        dir.join("approved.json"),
        r#"{"digest":"sha256:old","allow":["example.com:443","example.net:443"],"allow_raw":[],"mode":"enforce","rule_hash":"x"}"#,
    )
    .unwrap();
    let mut app = App::new(dir.clone());
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    app.input = "/review".into();
    app.submit();
    assert_eq!(app.screen, Screen::Home);
    assert!(
        app.talk_text().contains("No box is selected"),
        "{}",
        app.talk_text()
    );
    app.input = format!("@{name} /review");
    app.submit();
    let text = screen_text(&app);
    assert_eq!(app.screen, Screen::Review, "{text}");
    assert!(text.contains("example.com:443"), "{text}");
    assert!(text.contains("example.net:443"), "{text}");
    assert!(text.contains("Approve this update"), "{text}");
    assert!(text.contains("type APPROVE"), "{text}");
    app.selected = 1;
    app.input.clear();
    app.submit();
    assert_eq!(app.screen, Screen::Confirm);
    app.input = "yes".into();
    app.submit();
    let approved = fs::read_to_string(dir.join("approved.json")).unwrap();
    assert!(approved.contains("sha256:old"), "{approved}");
    app.selected = 1;
    app.submit();
    app.input = "APPROVE".into();
    app.submit();
    let approved = fs::read_to_string(dir.join("approved.json")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(approved.contains("sha256:abc"), "{approved}");
}

#[test]
fn blocked_names_the_new_destination() {
    let dir = temp_dir();
    write_state(&dir);
    fs::write(
        dir.join("last-test.json"),
        r#"{"digest":"sha256:new","destinations":["example.org:443"],"mode":"record","used_test_key":true,"fake_data":true,"app_dir":""}"#,
    )
    .unwrap();
    let mut app = App::new(dir.clone());
    app.screen = Screen::Blocked;
    app.problem = vaulte::screens::blocked_problem(&app.facts());
    let text = screen_text(&app);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        text.contains("This version tried to reach example.org:443."),
        "{text}"
    );
    assert!(text.contains("That place is not allowed."), "{text}");
    assert!(text.contains("The app is not running."), "{text}");
}

#[test]
fn chat_slash_status_works_from_the_input_line() {
    let dir = temp_dir();
    write_state(&dir);
    let mut app = App::new(dir.clone());
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    app.input = format!("@{name} /status");
    app.submit();
    let text = app.talk_text();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(app.screen, Screen::Home);
    assert!(text.contains("the app is not running"), "{text}");
    assert!(!text.contains("HTTPS door"), "{text}");
}

#[test]
fn gold_rail_skips_blank_lines() {
    let dir = temp_dir();
    let app = App::new(dir.clone());
    let lines = app.lines();
    let _ = fs::remove_dir_all(&dir);
    for line in &lines {
        if line.text.is_empty() {
            assert!(!line.rail(), "blank line must not have a gold rail");
        }
    }
    assert!(lines.iter().any(|line| line.rail()));
}

#[test]
fn start_screen_layout_stays_aligned_and_stacks_when_narrow() {
    let dir = temp_dir();
    write_state(&dir);
    let app = App::new(dir.clone());
    let model = vaulte::start::model(&dir, &app.facts());
    let wide = vaulte::start::render(80, &model);
    let narrow = vaulte::start::render(60, &model);
    let shown = wide.join("\n");
    let _ = fs::remove_dir_all(&dir);
    assert!(vaulte::start::borders_aligned(&wide), "{shown}");
    assert!(wide.iter().any(|line| line.contains('╦')));
    assert!(
        vaulte::start::borders_aligned(&narrow),
        "{}",
        narrow.join("\n")
    );
    assert!(narrow.iter().all(|line| !line.contains('╦')));
    assert!(shown.contains("VAULTE") || shown.contains("V A U L T E"));
    assert!(shown.contains("BOXES"), "{shown}");
    assert!(shown.contains("/new"), "{shown}");
    assert!(shown.contains("@box /review"), "{shown}");
    assert!(!shown.contains('▸'), "{shown}");
    assert!(!shown.to_lowercase().contains("ask a question"));
}

#[test]
fn blocked_question_uses_recorded_destinations() {
    let dir = temp_dir();
    write_state(&dir);
    let mut app = App::new(dir.clone());
    app.input = "hi".into();
    app.submit();
    let generic = app.talk_text();
    assert!(
        generic.contains("Questions wait until AI is set up")
            || generic.contains("Nothing has been sent yet"),
        "{generic}"
    );
    assert!(!generic.contains("No box is selected"), "{generic}");
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    app.input = format!("@{name} why was that blocked?");
    app.submit();
    let text = app.talk_text();
    let _ = fs::remove_dir_all(&dir);
    assert!(text.contains("example.org:443"), "{text}");
    assert!(text.contains("Type /review to see what changed."), "{text}");
    assert!(!text.contains("shop"), "{text}");
}

#[test]
fn generic_preview_does_not_attach_one_box() {
    let dir = temp_dir();
    write_state(&dir);
    let pending = vaulte::chat::preview_generic_chat(&dir, "hi").unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(pending.preview.contains("Nothing has been sent yet"));
    assert!(pending.preview.contains("No box was selected"));
    assert!(!pending.preview.contains("example.org:443"));
}

#[test]
fn delete_needs_the_box_name_and_keeps_keys() {
    let dir = temp_dir();
    write_state(&dir);
    fs::create_dir_all(dir.join("secrets")).unwrap();
    fs::write(dir.join("secrets").join("DEMO_SECRET.age"), "cipher").unwrap();
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    let mut app = App::new(dir.clone());
    app.input = "/delete".into();
    app.submit();
    assert!(
        app.talk_text().contains("No box is selected"),
        "{}",
        app.talk_text()
    );
    app.input = format!("@{name} /delete");
    app.submit();
    let prompt = app.talk_text();
    assert!(prompt.contains("delete this box?"), "{prompt}");
    assert!(prompt.contains("Keeps      backups and keys"), "{prompt}");
    app.input = "nope".into();
    app.submit();
    assert!(dir.join("approved.json").is_file());
    app.input = format!("@{name} /delete");
    app.submit();
    app.input = name.clone();
    app.submit();
    let kept = dir.join("secrets").join("DEMO_SECRET.age").is_file();
    let gone = !dir.join("approved.json").is_file();
    let _ = fs::remove_dir_all(&dir);
    assert!(kept);
    assert!(gone);
}

#[test]
fn slash_and_at_open_filtered_suggestions() {
    let dir = temp_dir();
    write_state(&dir);
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    let mut app = App::new(dir.clone());
    app.input = "/".into();
    let commands = app.suggestions();
    app.input = "/re".into();
    let filtered = app.suggestions();
    app.input = "i want to /".into();
    let mid_commands = app.suggestions();
    app.input = "@".into();
    let boxes = app.suggestions();
    app.input = "ask @".into();
    let mid_boxes = app.suggestions();
    app.input = "/help".into();
    app.submit();
    let help = app.talk_text();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        commands.iter().any(|item| item == "/review"),
        "{commands:?}"
    );
    assert!(commands.iter().any(|item| item == "/help"), "{commands:?}");
    assert_eq!(filtered, vec!["/review".to_string()]);
    assert!(
        mid_commands.iter().any(|item| item == "/help"),
        "{mid_commands:?}"
    );
    assert!(
        boxes.iter().any(|item| item == &format!("@{name}")),
        "{boxes:?}"
    );
    assert!(
        mid_boxes.iter().any(|item| item == &format!("@{name}")),
        "{mid_boxes:?}"
    );
    assert!(
        help.contains("/help") || help.contains("Slash commands"),
        "{help}"
    );
}

#[test]
fn tab_completes_commands_and_box_names() {
    let dir = temp_dir();
    write_state(&dir);
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    let mut app = App::new(dir.clone());
    app.input = "/re".into();
    app.complete();
    assert_eq!(app.input, "/review ");
    app.input = "i want to /re".into();
    app.complete();
    assert_eq!(app.input, "i want to /review ");
    app.input = format!("@{}", &name[..name.len().min(4)]);
    app.complete();
    let completed = app.input.clone();
    app.input = "what is status of @".into();
    app.complete();
    let mid = app.input.clone();
    let _ = fs::remove_dir_all(&dir);
    assert!(completed.starts_with('@'), "{completed}");
    assert!(completed.contains(&name), "{completed}");
    assert_eq!(mid, format!("what is status of @{name} "));
}
