use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::engine::{BoxHandle, Engine, EngineError};
use crate::profile::{BoxProfile, NetworkKind};

pub const FRONT_HOST_PORT: u16 = 18080;

#[derive(Clone, Debug)]
pub struct GuardConfig {
    pub mode: String,
    pub allow: Vec<String>,
    pub allow_raw: Vec<String>,
    pub upstream: Option<String>,
    pub allow_private_answers: bool,
    pub forward_unapproved: bool,
    pub use_fake_dns: bool,
}

impl GuardConfig {
    pub fn enforce(allow: Vec<String>) -> Self {
        Self {
            mode: "enforce".into(),
            allow,
            allow_raw: Vec::new(),
            upstream: None,
            allow_private_answers: false,
            forward_unapproved: false,
            use_fake_dns: false,
        }
    }

    pub fn record() -> Self {
        Self {
            mode: "record".into(),
            allow: Vec::new(),
            allow_raw: Vec::new(),
            upstream: None,
            allow_private_answers: false,
            forward_unapproved: false,
            use_fake_dns: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BoxStartOptions {
    pub data_dir: Option<PathBuf>,
    pub secrets_dir: Option<PathBuf>,
    pub front_port: Option<u16>,
}

pub struct GuardedBox {
    engine: Engine,
    pub app: BoxHandle,
    pub guard: String,
    pub dns: Option<String>,
    pub front: Option<String>,
    pub door: Option<String>,
    pub front_port: Option<u16>,
    pub internal: String,
    pub egress: String,
    pub guard_ip: String,
    pub log_dir: PathBuf,
}

impl GuardedBox {
    pub fn events(&self) -> String {
        fs::read_to_string(self.log_dir.join("events.jsonl")).unwrap_or_default()
    }

    pub async fn dns_queries(&self) -> Result<String, EngineError> {
        let Some(dns) = &self.dns else {
            return Ok(String::new());
        };
        let result = self
            .engine
            .exec(
                dns,
                &[
                    "python3".into(),
                    "-c".into(),
                    "print(open('/queries.log').read())".into(),
                ],
            )
            .await?;
        Ok(result.combined())
    }

    pub async fn stop_guard(&self) -> Result<(), EngineError> {
        self.engine.stop_container(&self.guard).await
    }

    pub async fn cleanup(self) -> Result<(), EngineError> {
        let _ = self.engine.remove_container(self.app.name()).await;
        let _ = self.engine.remove_container(&self.guard).await;
        if let Some(front) = &self.front {
            let _ = self.engine.remove_container(front).await;
        }
        if let Some(dns) = &self.dns {
            let _ = self.engine.remove_container(dns).await;
        }
        let _ = self.engine.remove_network(&self.internal).await;
        let _ = self.engine.remove_network(&self.egress).await;
        if let Some(door) = &self.door {
            let _ = self.engine.remove_network(door).await;
        }
        let _ = fs::remove_dir_all(&self.log_dir);
        Ok(())
    }
}

impl Engine {
    pub async fn start_guarded(
        &self,
        app_image: String,
        config: GuardConfig,
    ) -> Result<GuardedBox, EngineError> {
        self.start_guarded_with_env(app_image, config, Vec::new())
            .await
    }

    pub async fn start_guarded_with_env(
        &self,
        app_image: String,
        config: GuardConfig,
        extra_env: Vec<String>,
    ) -> Result<GuardedBox, EngineError> {
        self.start_guarded_with_options(app_image, config, extra_env, BoxStartOptions::default())
            .await
    }

    pub async fn start_guarded_with_options(
        &self,
        app_image: String,
        config: GuardConfig,
        extra_env: Vec<String>,
        options: BoxStartOptions,
    ) -> Result<GuardedBox, EngineError> {
        let (guard_image, dns_image) = self.fixture_guard_images().await?;
        let internal = self.create_network(NetworkKind::IsolatedInternal).await?;
        let egress = self.create_network(NetworkKind::Bridge).await?;
        let log_dir = unique_log_dir();
        fs::create_dir_all(&log_dir).map_err(|err| EngineError::Message(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&log_dir, fs::Permissions::from_mode(0o777));
        }

        if let Some(data_dir) = &options.data_dir {
            prepare_data_dir(data_dir)?;
        }

        let dns = if config.use_fake_dns {
            Some(self.start_dns_fixture(&dns_image, &egress).await?)
        } else {
            None
        };
        let upstream = if let Some(upstream) = config.upstream.clone() {
            upstream
        } else if let Some(dns_name) = &dns {
            format!("{}:53", self.container_ip(dns_name, Some(&egress)).await?)
        } else {
            "1.1.1.1:53".into()
        };

        let mut args = vec![
            "--mode".into(),
            config.mode.clone(),
            "--upstream".into(),
            upstream,
            "--log".into(),
            "/events/events.jsonl".into(),
        ];
        for allow in &config.allow {
            args.push("--allow".into());
            args.push(allow.clone());
        }
        for allow in &config.allow_raw {
            args.push("--allow-raw".into());
            args.push(allow.clone());
        }
        if config.allow_private_answers {
            args.push("--allow-private-answers".into());
        }
        if config.forward_unapproved {
            args.push("--forward-unapproved".into());
        }

        let guard = self
            .start_guard_container(
                &guard_image,
                &egress,
                &internal,
                log_dir.to_str().unwrap_or("/tmp"),
                args,
            )
            .await?;
        let guard_ip = self.container_ip(&guard, Some(&internal)).await?;

        let mut env = vec![
            format!("HTTP_PROXY=http://{guard_ip}:3128"),
            format!("HTTPS_PROXY=http://{guard_ip}:3128"),
            "NO_PROXY=127.0.0.1,localhost".into(),
        ];
        env.extend(extra_env);
        let mut profile = BoxProfile::hardened(app_image.clone())
            .with_dns(vec![guard_ip.clone()])
            .with_env(env);
        if let Some(data_dir) = options.data_dir.clone() {
            profile = profile.with_data_dir(data_dir);
        }
        if let Some(secrets_dir) = options.secrets_dir.clone() {
            profile = profile.with_ro_bind(format!(
                "{}:/run/secrets:ro",
                secrets_dir.display()
            ));
            profile.env.push("VAULTE_SECRETS=/run/secrets".into());
        }
        if config.mode == "record" {
            let ca_path = write_test_ca_bundle(self, &guard, &app_image, &log_dir).await?;
            profile = profile.with_ro_bind(format!("{}:/vaulte-test-ca.pem:ro", ca_path.display()));
            profile.env.push("SSL_CERT_FILE=/vaulte-test-ca.pem".into());
            profile.env.push("REQUESTS_CA_BUNDLE=/vaulte-test-ca.pem".into());
        }
        profile.network = NetworkKind::IsolatedInternal;
        let app = self.start_box_on_network(profile, &internal).await?;
        app.wait_http().await?;

        let mut front = None;
        let mut door = None;
        if let Some(front_port) = options.front_port {
            let door_net = self.create_network(NetworkKind::Bridge).await?;
            let image = self.fixture_front_image().await?;
            let app_ip = self.container_ip(app.name(), Some(&internal)).await?;
            let proxy = self
                .start_front_proxy(&image, &door_net, &internal, &app_ip, front_port)
                .await?;
            front = Some(proxy);
            door = Some(door_net);
        }

        Ok(GuardedBox {
            engine: self.clone(),
            app,
            guard,
            dns,
            front,
            door,
            front_port: options.front_port,
            internal,
            egress,
            guard_ip,
            log_dir,
        })
    }
}

async fn write_test_ca_bundle(
    engine: &Engine,
    guard: &str,
    app_image: &str,
    log_dir: &Path,
) -> Result<PathBuf, EngineError> {
    let mut pem = String::new();
    for _ in 0..40 {
        let result = engine
            .exec(
                guard,
                &["cat".into(), "/tmp/vaulte-test-ca.pem".into()],
            )
            .await?;
        if result.succeeded() && result.stdout.contains("BEGIN CERTIFICATE") {
            pem = result.stdout;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    if !pem.contains("BEGIN CERTIFICATE") {
        return Err(EngineError::Message(
            "test guard did not publish the local test CA".into(),
        ));
    }
    let mut bundle = engine.image_ca_bundle(app_image).await.unwrap_or_default();
    if !bundle.ends_with('\n') && !bundle.is_empty() {
        bundle.push('\n');
    }
    bundle.push_str(&pem);
    let path = log_dir.join("vaulte-test-ca.pem");
    fs::write(&path, bundle).map_err(|err| EngineError::Message(err.to_string()))?;
    Ok(path)
}

fn prepare_data_dir(data_dir: &Path) -> Result<(), EngineError> {
    fs::create_dir_all(data_dir).map_err(|err| EngineError::Message(err.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o777));
    }
    Ok(())
}

fn unique_log_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Engine::workspace_root()
        .join("target")
        .join("m2-logs")
        .join(format!("{nanos}"))
}
