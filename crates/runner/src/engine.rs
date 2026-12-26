use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::models::{
    ContainerCreateBody, EndpointSettings, HostConfig, NetworkConnectRequest, NetworkCreateRequest,
    NetworkingConfig,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectNetworkOptionsBuilder, RemoveContainerOptionsBuilder,
};
use bollard::Docker;
use futures_util::StreamExt;
use thiserror::Error;
use tokio::sync::OnceCell;

use crate::profile::{
    BoxProfile, NetworkKind, HARDENED_CPU_NANOS, HARDENED_MEMORY_BYTES, HARDENED_PIDS, RUNTIME_UID,
};

static NAME_SEQ: AtomicU64 = AtomicU64::new(1);
static IMAGES: OnceCell<FixtureImages> = OnceCell::const_new();

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("docker: {0}")]
    Docker(#[from] bollard::errors::Error),
    #[error("{0}")]
    Message(String),
}

#[derive(Clone, Debug)]
pub struct FixtureImages {
    pub distroless: String,
    pub shell: String,
}

#[derive(Clone, Debug)]
pub struct StartedBox {
    pub container: String,
    pub network: Option<String>,
    pub image: String,
    pub profile: BoxProfile,
}

pub struct BoxHandle {
    engine: Engine,
    pub started: StartedBox,
}

#[derive(Clone)]
pub struct Engine {
    docker: Docker,
}

#[derive(Clone, Debug)]
pub struct ExecResult {
    pub exit_code: Option<i64>,
    pub stdout: String,
    pub stderr: String,
    pub start_error: Option<String>,
}

impl ExecResult {
    pub fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    pub fn succeeded(&self) -> bool {
        self.start_error.is_none() && self.exit_code == Some(0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    Connected,
    Refused,
    Blocked,
    Other(String),
}

impl Reach {
    pub fn reached_host(&self) -> bool {
        matches!(self, Self::Connected | Self::Refused)
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked)
    }
}

#[derive(Clone, Debug)]
pub struct ProbeOutcome {
    pub ok: bool,
    pub detail: String,
}

impl Engine {
    pub fn connect() -> Result<Self, EngineError> {
        let docker = Docker::connect_with_local_defaults()?;
        Ok(Self { docker })
    }

    pub async fn ping(&self) -> Result<(), EngineError> {
        self.docker.ping().await?;
        Ok(())
    }

    pub async fn docker_version(&self) -> Result<String, EngineError> {
        let version = self.docker.version().await?;
        Ok(version.version.unwrap_or_else(|| "unknown".into()))
    }

    pub fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))
    }

    pub async fn fixture_images(&self) -> Result<FixtureImages, EngineError> {
        let images = IMAGES
            .get_or_try_init(|| async { self.build_fixtures().await })
            .await?;
        Ok(images.clone())
    }

    async fn build_fixtures(&self) -> Result<FixtureImages, EngineError> {
        let root = Self::workspace_root();
        let distroless = "keepstead-m1-python-hello:local".to_string();
        let shell = "keepstead-m1-python-hello-shell:local".to_string();
        build_image(&root.join("fixtures/python-hello"), &distroless)?;
        build_image(&root.join("fixtures/python-hello-shell"), &shell)?;
        Ok(FixtureImages { distroless, shell })
    }

    pub async fn start_box(&self, profile: BoxProfile) -> Result<BoxHandle, EngineError> {
        let network = match profile.network {
            NetworkKind::IsolatedInternal => Some(self.create_network(NetworkKind::IsolatedInternal).await?),
            NetworkKind::PlainInternal => Some(self.create_network(NetworkKind::PlainInternal).await?),
            NetworkKind::Bridge => None,
        };
        let container = unique_name("ks-box");
        self.create_and_start(&container, &profile, network.as_deref())
            .await?;
        Ok(BoxHandle {
            engine: self.clone(),
            started: StartedBox {
                container,
                network,
                image: profile.image.clone(),
                profile,
            },
        })
    }

    pub async fn start_helper_http(&self, network: Option<&str>) -> Result<String, EngineError> {
        let images = self.fixture_images().await?;
        let name = unique_name("ks-peer");
        let mut profile = BoxProfile::hardened(images.shell.clone());
        profile.network = if network.is_some() {
            NetworkKind::IsolatedInternal
        } else {
            NetworkKind::Bridge
        };
        profile.readonly_rootfs = true;
        self.create_and_start(&name, &profile, network).await?;
        Ok(name)
    }

    pub async fn create_network(&self, kind: NetworkKind) -> Result<String, EngineError> {
        let name = unique_name(match kind {
            NetworkKind::IsolatedInternal => "ks-iso",
            NetworkKind::PlainInternal => "ks-plain",
            NetworkKind::Bridge => "ks-bridge",
        });
        let mut options = HashMap::new();
        let internal = match kind {
            NetworkKind::IsolatedInternal => {
                options.insert(
                    "com.docker.network.bridge.gateway_mode_ipv4".into(),
                    "isolated".into(),
                );
                options.insert(
                    "com.docker.network.bridge.gateway_mode_ipv6".into(),
                    "isolated".into(),
                );
                true
            }
            NetworkKind::PlainInternal => true,
            NetworkKind::Bridge => false,
        };
        self.docker
            .create_network(NetworkCreateRequest {
                name: name.clone(),
                driver: Some("bridge".into()),
                internal: Some(internal),
                enable_ipv6: Some(false),
                options: Some(options),
                labels: Some(HashMap::from([(
                    "keepstead.milestone".into(),
                    "1".into(),
                )])),
                ..Default::default()
            })
            .await?;
        Ok(name)
    }

    async fn create_and_start(
        &self,
        name: &str,
        profile: &BoxProfile,
        network: Option<&str>,
    ) -> Result<(), EngineError> {
        let tmp_flags = if profile.noexec_tmp {
            "rw,noexec,nosuid,nodev,size=67108864"
        } else {
            "rw,exec,nosuid,nodev,size=67108864"
        };
        let tmpfs_opt = format!("{tmp_flags},uid={RUNTIME_UID},gid={RUNTIME_UID},mode=1777");
        let mut tmpfs = HashMap::new();
        tmpfs.insert("/tmp".into(), tmpfs_opt.clone());
        tmpfs.insert("/data".into(), tmpfs_opt);

        let mut binds = Vec::new();
        if profile.mount_docker_socket {
            binds.push("/var/run/docker.sock:/var/run/docker.sock".into());
        }

        let network_mode = network.unwrap_or("bridge").to_string();
        let networking_config = network.map(|net| NetworkingConfig {
            endpoints_config: Some(HashMap::from([(
                net.to_string(),
                EndpointSettings::default(),
            )])),
        });

        let host_config = HostConfig {
            memory: Some(HARDENED_MEMORY_BYTES),
            nano_cpus: Some(HARDENED_CPU_NANOS),
            pids_limit: Some(HARDENED_PIDS),
            readonly_rootfs: Some(profile.readonly_rootfs),
            cap_drop: if profile.drop_all_caps {
                Some(vec!["ALL".into()])
            } else {
                None
            },
            security_opt: if profile.no_new_privileges {
                Some(vec!["no-new-privileges:true".into()])
            } else {
                None
            },
            privileged: Some(false),
            network_mode: Some(network_mode),
            tmpfs: Some(tmpfs),
            binds: if binds.is_empty() { None } else { Some(binds) },
            extra_hosts: if profile.extra_hosts.is_empty() {
                None
            } else {
                Some(profile.extra_hosts.clone())
            },
            publish_all_ports: Some(false),
            ..Default::default()
        };

        let body = ContainerCreateBody {
            image: Some(profile.image.clone()),
            user: Some(format!("{RUNTIME_UID}:{RUNTIME_UID}")),
            host_config: Some(host_config),
            networking_config,
            ..Default::default()
        };

        let options = CreateContainerOptionsBuilder::default().name(name).build();
        self.docker.create_container(Some(options), body).await?;
        self.docker.start_container(name, None).await?;
        self.wait_until_running(name).await?;
        Ok(())
    }

    async fn wait_until_running(&self, name: &str) -> Result<(), EngineError> {
        for _ in 0..50 {
            let inspect = self.docker.inspect_container(name, None).await?;
            if inspect
                .state
                .as_ref()
                .and_then(|state| state.running)
                .unwrap_or(false)
            {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Err(EngineError::Message(format!(
            "container {name} did not start"
        )))
    }

    pub async fn inspect_container(
        &self,
        name: &str,
    ) -> Result<bollard::models::ContainerInspectResponse, EngineError> {
        Ok(self.docker.inspect_container(name, None).await?)
    }

    pub async fn inspect_network(
        &self,
        name: &str,
    ) -> Result<bollard::models::NetworkInspect, EngineError> {
        let options = InspectNetworkOptionsBuilder::default().build();
        Ok(self.docker.inspect_network(name, Some(options)).await?)
    }

    pub async fn container_ip(&self, name: &str, network: Option<&str>) -> Result<String, EngineError> {
        let inspect = self.inspect_container(name).await?;
        let networks = inspect
            .network_settings
            .and_then(|settings| settings.networks)
            .ok_or_else(|| EngineError::Message(format!("{name} has no networks")))?;
        if let Some(network) = network {
            let ip = networks
                .get(network)
                .and_then(|endpoint| endpoint.ip_address.clone())
                .filter(|ip| !ip.is_empty())
                .ok_or_else(|| EngineError::Message(format!("{name} has no IP on {network}")))?;
            return Ok(ip);
        }
        networks
            .values()
            .find_map(|endpoint| endpoint.ip_address.clone().filter(|ip| !ip.is_empty()))
            .ok_or_else(|| EngineError::Message(format!("{name} has no IP")))
    }

    pub async fn network_gateway(&self, name: &str) -> Result<Option<String>, EngineError> {
        let inspect = self.inspect_network(name).await?;
        let gateway = inspect
            .ipam
            .and_then(|ipam| ipam.config)
            .and_then(|configs| configs.into_iter().find_map(|cfg| cfg.gateway))
            .filter(|gw| !gw.is_empty() && gw != "invalid IP");
        Ok(gateway)
    }

    pub async fn connect_container_to_network(
        &self,
        container: &str,
        network: &str,
    ) -> Result<(), EngineError> {
        self.docker
            .connect_network(
                network,
                NetworkConnectRequest {
                    container: container.to_string(),
                    endpoint_config: Some(EndpointSettings::default()),
                },
            )
            .await?;
        Ok(())
    }

    pub async fn python(&self, container: &str, code: &str) -> Result<ExecResult, EngineError> {
        let interpreter = self.python_bin(container).await?;
        self.exec(container, &[interpreter, "-c".into(), code.to_string()])
            .await
    }

    pub async fn python_bin(&self, container: &str) -> Result<String, EngineError> {
        for candidate in ["/usr/bin/python3.13", "/usr/local/bin/python3", "/usr/bin/python3"] {
            let result = self
                .exec(container, &[candidate.to_string(), "-c".into(), "print(1)".into()])
                .await?;
            if result.succeeded() {
                return Ok(candidate.to_string());
            }
        }
        Err(EngineError::Message(format!(
            "no python interpreter in {container}"
        )))
    }

    pub async fn exec(&self, container: &str, cmd: &[String]) -> Result<ExecResult, EngineError> {
        let created = match self
            .docker
            .create_exec(
                container,
                CreateExecOptions {
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    cmd: Some(cmd.to_vec()),
                    user: Some(format!("{RUNTIME_UID}:{RUNTIME_UID}")),
                    ..Default::default()
                },
            )
            .await
        {
            Ok(created) => created,
            Err(err) => {
                return Ok(ExecResult {
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    start_error: Some(err.to_string()),
                });
            }
        };

        let started = match self.docker.start_exec(&created.id, None).await {
            Ok(started) => started,
            Err(err) => {
                return Ok(ExecResult {
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    start_error: Some(err.to_string()),
                });
            }
        };

        let mut stdout = String::new();
        let mut stderr = String::new();
        if let StartExecResults::Attached { mut output, .. } = started {
            while let Some(chunk) = output.next().await {
                match chunk {
                    Ok(bollard::container::LogOutput::StdOut { message }) => {
                        stdout.push_str(&String::from_utf8_lossy(&message));
                    }
                    Ok(bollard::container::LogOutput::StdErr { message }) => {
                        stderr.push_str(&String::from_utf8_lossy(&message));
                    }
                    Ok(bollard::container::LogOutput::Console { message }) => {
                        stdout.push_str(&String::from_utf8_lossy(&message));
                    }
                    Ok(_) => {}
                    Err(err) => {
                        return Ok(ExecResult {
                            exit_code: None,
                            stdout,
                            stderr,
                            start_error: Some(err.to_string()),
                        });
                    }
                }
            }
        }

        let inspect = self.docker.inspect_exec(&created.id).await.ok();
        Ok(ExecResult {
            exit_code: inspect.and_then(|info| info.exit_code),
            stdout,
            stderr,
            start_error: None,
        })
    }

    pub async fn remove_container(&self, name: &str) -> Result<(), EngineError> {
        let options = RemoveContainerOptionsBuilder::default().force(true).build();
        match self.docker.remove_container(name, Some(options)).await {
            Ok(()) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    pub async fn remove_network(&self, name: &str) -> Result<(), EngineError> {
        match self.docker.remove_network(name).await {
            Ok(()) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

impl BoxHandle {
    pub fn name(&self) -> &str {
        &self.started.container
    }

    pub async fn python(&self, code: &str) -> Result<ExecResult, EngineError> {
        self.engine.python(&self.started.container, code).await
    }

    pub async fn exec(&self, cmd: &[String]) -> Result<ExecResult, EngineError> {
        self.engine.exec(&self.started.container, cmd).await
    }

    pub async fn wait_http(&self) -> Result<(), EngineError> {
        for _ in 0..50 {
            let result = self
                .python(
                    r#"
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:8080/", timeout=1).read().decode())
"#,
                )
                .await?;
            if result.succeeded() && result.stdout.contains("keepstead-hello") {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Err(EngineError::Message(format!(
            "{} did not serve HTTP on 8080",
            self.started.container
        )))
    }

    pub async fn cleanup(self) -> Result<(), EngineError> {
        self.engine.remove_container(&self.started.container).await?;
        if let Some(network) = &self.started.network {
            self.engine.remove_network(network).await?;
        }
        Ok(())
    }
}

fn unique_name(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = NAME_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{nanos}-{seq}")
}

fn build_image(context: &Path, tag: &str) -> Result<(), EngineError> {
    let output = Command::new("docker")
        .args(["build", "-t", tag, context.to_str().unwrap_or(".")])
        .output()
        .map_err(|err| EngineError::Message(format!("docker build failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message(format!(
            "docker build {tag} failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}
