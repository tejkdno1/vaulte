use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bollard::Docker;
use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::models::{
    ContainerCreateBody, EndpointSettings, HostConfig, NetworkConnectRequest, NetworkCreateRequest,
    NetworkingConfig,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectNetworkOptionsBuilder, RemoveContainerOptionsBuilder,
};
use futures_util::StreamExt;
use thiserror::Error;
use tokio::sync::OnceCell;

use crate::profile::{
    BoxProfile, HARDENED_CPU_NANOS, HARDENED_MEMORY_BYTES, HARDENED_PIDS, NetworkKind, RUNTIME_UID,
};

static NAME_SEQ: AtomicU64 = AtomicU64::new(1);
static IMAGES: OnceCell<FixtureImages> = OnceCell::const_new();
static GUARD_IMAGES: OnceCell<(String, String)> = OnceCell::const_new();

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
        let distroless = "vaulte-m1-python-hello:local".to_string();
        let shell = "vaulte-m1-python-hello-shell:local".to_string();
        build_image(&root.join("fixtures/python-hello"), &distroless)?;
        build_image(&root.join("fixtures/python-hello-shell"), &shell)?;
        Ok(FixtureImages { distroless, shell })
    }

    pub async fn start_box_on_network(
        &self,
        profile: BoxProfile,
        network: &str,
    ) -> Result<BoxHandle, EngineError> {
        let container = unique_name("vaulte-box");
        self.create_and_start(&container, &profile, Some(network))
            .await?;
        Ok(BoxHandle {
            engine: self.clone(),
            started: StartedBox {
                container,
                network: None,
                image: profile.image.clone(),
                profile,
            },
        })
    }

    pub async fn start_box(&self, profile: BoxProfile) -> Result<BoxHandle, EngineError> {
        let network = match profile.network {
            NetworkKind::IsolatedInternal => {
                Some(self.create_network(NetworkKind::IsolatedInternal).await?)
            }
            NetworkKind::PlainInternal => {
                Some(self.create_network(NetworkKind::PlainInternal).await?)
            }
            NetworkKind::Bridge => None,
        };
        let container = unique_name("vaulte-box");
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
        let name = unique_name("vaulte-peer");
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
            NetworkKind::IsolatedInternal => "vaulte-iso",
            NetworkKind::PlainInternal => "vaulte-plain",
            NetworkKind::Bridge => "vaulte-bridge",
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
                labels: Some(HashMap::from([("vaulte.milestone".into(), "1".into())])),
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
        if profile.data_dir.is_none() {
            tmpfs.insert("/data".into(), tmpfs_opt);
        }

        let mut binds = Vec::new();
        if let Some(data_dir) = &profile.data_dir {
            binds.push(format!("{}:/data:rw", data_dir.display()));
        }
        binds.extend(profile.extra_ro_binds.clone());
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
            dns: if profile.dns.is_empty() {
                None
            } else {
                Some(profile.dns.clone())
            },
            publish_all_ports: Some(false),
            ..Default::default()
        };

        let body = ContainerCreateBody {
            image: Some(profile.image.clone()),
            user: Some(format!("{RUNTIME_UID}:{RUNTIME_UID}")),
            env: if profile.env.is_empty() {
                None
            } else {
                Some(profile.env.clone())
            },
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

    pub async fn image_id(&self, name: &str) -> Result<String, EngineError> {
        let output = Command::new("docker")
            .args(["image", "inspect", "--format", "{{.Id}}", name])
            .output()
            .map_err(|err| EngineError::Message(format!("docker image inspect failed: {err}")))?;
        if !output.status.success() {
            return Err(EngineError::Message(format!(
                "image {name} is missing: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if id.is_empty() {
            return Err(EngineError::Message(format!("image {name} has no digest")));
        }
        Ok(id)
    }

    pub async fn image_ca_bundle(&self, image: &str) -> Result<String, EngineError> {
        let name = format!(
            "vaulte-ca-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let created = Command::new("docker")
            .args(["create", "--name", &name, image])
            .output()
            .map_err(|err| EngineError::Message(format!("docker create failed: {err}")))?;
        if !created.status.success() {
            return Err(EngineError::Message(format!(
                "could not inspect image CA bundle: {}",
                String::from_utf8_lossy(&created.stderr)
            )));
        }
        let dest = std::env::temp_dir().join(format!("{name}.crt"));
        let copied = Command::new("docker")
            .args([
                "cp",
                &format!("{name}:/etc/ssl/certs/ca-certificates.crt"),
                dest.to_str().unwrap_or("/tmp/vaulte-ca.crt"),
            ])
            .output();
        let _ = Command::new("docker").args(["rm", "-f", &name]).output();
        let copied =
            copied.map_err(|err| EngineError::Message(format!("docker cp failed: {err}")))?;
        if !copied.status.success() {
            return Err(EngineError::Message(
                "image has no CA bundle to combine with the test CA".into(),
            ));
        }
        let text =
            std::fs::read_to_string(&dest).map_err(|err| EngineError::Message(err.to_string()))?;
        let _ = std::fs::remove_file(&dest);
        Ok(text)
    }

    pub async fn container_image_id(&self, name: &str) -> Result<String, EngineError> {
        let inspect = self.inspect_container(name).await?;
        inspect
            .image
            .filter(|id| !id.is_empty())
            .ok_or_else(|| EngineError::Message(format!("{name} has no image id")))
    }

    pub async fn container_running(&self, name: &str) -> Result<bool, EngineError> {
        match self.inspect_container(name).await {
            Ok(inspect) => Ok(inspect
                .state
                .as_ref()
                .and_then(|state| state.running)
                .unwrap_or(false)),
            Err(_) => Ok(false),
        }
    }

    pub fn inspect_python_app(dir: &Path) -> Result<(), EngineError> {
        if !dir.is_dir() {
            return Err(EngineError::Message(format!(
                "app folder {} is missing",
                dir.display()
            )));
        }
        if !dir.join("Dockerfile").is_file() {
            return Err(EngineError::Message(
                "simple Python apps need a Dockerfile in the app folder".into(),
            ));
        }
        let has_python = dir.join("app.py").is_file()
            || std::fs::read_dir(dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .any(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("py"));
        if !has_python {
            return Err(EngineError::Message(
                "simple Python apps need a .py file in the app folder".into(),
            ));
        }
        Ok(())
    }

    pub async fn build_python_app(&self, dir: &Path) -> Result<(String, String), EngineError> {
        Self::inspect_python_app(dir)?;
        let name = dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("app");
        let tag = format!("vaulte-app-{name}:local");
        let staging = filtered_build_dir(dir)?;
        let built = build_image(&staging, &tag);
        let _ = fs::remove_dir_all(&staging);
        built?;
        let digest = self.image_id(&tag).await?;
        Ok((tag, digest))
    }

    pub async fn build_m3_fixture(&self, variant: &str) -> Result<(String, String), EngineError> {
        let root = Self::workspace_root();
        let (dir, tag) = match variant {
            "v2" => (
                root.join("fixtures/python-hello-outbound-v2"),
                "vaulte-m3-python-hello-v2:local",
            ),
            _ => (
                root.join("fixtures/python-hello-outbound"),
                "vaulte-m3-python-hello:local",
            ),
        };
        build_image(&dir, tag)?;
        let digest = self.image_id(tag).await?;
        Ok((tag.to_string(), digest))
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

    pub async fn container_ip(
        &self,
        name: &str,
        network: Option<&str>,
    ) -> Result<String, EngineError> {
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
        for candidate in [
            "/usr/bin/python3.13",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
        ] {
            let result = self
                .exec(
                    container,
                    &[candidate.to_string(), "-c".into(), "print(1)".into()],
                )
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

    pub async fn stop_container(&self, name: &str) -> Result<(), EngineError> {
        match self.docker.stop_container(name, None).await {
            Ok(_) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304, ..
            }) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    pub async fn fixture_front_image(&self) -> Result<String, EngineError> {
        let image = "vaulte-front-proxy:local".to_string();
        let root = Self::workspace_root();
        build_image(&root.join("fixtures/front-proxy"), &image)?;
        Ok(image)
    }

    pub async fn start_front_proxy(
        &self,
        image: &str,
        door: &str,
        internal: &str,
        app_ip: &str,
        host_port: u16,
    ) -> Result<String, EngineError> {
        let name = unique_name("vaulte-front");
        let mut port_bindings = HashMap::new();
        port_bindings.insert(
            "8080/tcp".into(),
            Some(vec![bollard::models::PortBinding {
                host_ip: Some("127.0.0.1".into()),
                host_port: Some(host_port.to_string()),
            }]),
        );
        let host_config = HostConfig {
            memory: Some(HARDENED_MEMORY_BYTES),
            nano_cpus: Some(HARDENED_CPU_NANOS),
            pids_limit: Some(HARDENED_PIDS),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".into()]),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            privileged: Some(false),
            network_mode: Some(door.to_string()),
            port_bindings: Some(port_bindings),
            publish_all_ports: Some(false),
            tmpfs: Some(HashMap::from([(
                "/tmp".into(),
                "rw,noexec,nosuid,nodev,size=16777216".into(),
            )])),
            ..Default::default()
        };
        let body = ContainerCreateBody {
            image: Some(image.to_string()),
            user: Some(format!("{RUNTIME_UID}:{RUNTIME_UID}")),
            env: Some(vec![
                format!("APP_HOST={app_ip}"),
                "APP_PORT=8080".into(),
                "LISTEN_PORT=8080".into(),
            ]),
            exposed_ports: Some(vec!["8080/tcp".into()]),
            host_config: Some(host_config),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(
                    door.to_string(),
                    EndpointSettings::default(),
                )])),
            }),
            ..Default::default()
        };
        let options = CreateContainerOptionsBuilder::default().name(&name).build();
        self.docker.create_container(Some(options), body).await?;
        self.docker.start_container(&name, None).await?;
        self.wait_until_running(&name).await?;
        self.connect_container_to_network(&name, internal).await?;
        Ok(name)
    }

    pub async fn start_caddy(
        &self,
        door: &str,
        internal: &str,
        tls_dir: &std::path::Path,
        host_port: u16,
        listen_port: u16,
    ) -> Result<String, EngineError> {
        let name = unique_name("vaulte-caddy");
        let tls = tls_dir
            .canonicalize()
            .unwrap_or_else(|_| tls_dir.to_path_buf());
        let mut port_bindings = HashMap::new();
        port_bindings.insert(
            format!("{listen_port}/tcp"),
            Some(vec![bollard::models::PortBinding {
                host_ip: Some("127.0.0.1".into()),
                host_port: Some(host_port.to_string()),
            }]),
        );
        let host_config = HostConfig {
            memory: Some(HARDENED_MEMORY_BYTES),
            nano_cpus: Some(HARDENED_CPU_NANOS),
            pids_limit: Some(HARDENED_PIDS),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".into()]),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            privileged: Some(false),
            network_mode: Some(door.to_string()),
            port_bindings: Some(port_bindings),
            publish_all_ports: Some(false),
            binds: Some(vec![
                format!("{}:/certs:ro", tls.display()),
                format!(
                    "{}:/etc/caddy/Caddyfile:ro",
                    tls.join("Caddyfile").display()
                ),
            ]),
            tmpfs: Some(HashMap::from([
                ("/tmp".into(), "rw,noexec,nosuid,nodev,size=16777216".into()),
                (
                    "/config".into(),
                    "rw,noexec,nosuid,nodev,size=16777216".into(),
                ),
                (
                    "/data".into(),
                    "rw,noexec,nosuid,nodev,size=16777216".into(),
                ),
            ])),
            ..Default::default()
        };
        let body = ContainerCreateBody {
            image: Some(crate::https::CADDY_IMAGE.to_string()),
            cmd: Some(vec![
                "caddy".into(),
                "run".into(),
                "--config".into(),
                "/etc/caddy/Caddyfile".into(),
                "--adapter".into(),
                "caddyfile".into(),
            ]),
            exposed_ports: Some(vec![format!("{listen_port}/tcp")]),
            host_config: Some(host_config),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(
                    door.to_string(),
                    EndpointSettings::default(),
                )])),
            }),
            ..Default::default()
        };
        let options = CreateContainerOptionsBuilder::default().name(&name).build();
        self.docker.create_container(Some(options), body).await?;
        self.docker.start_container(&name, None).await?;
        self.wait_until_running(&name).await?;
        self.connect_container_to_network(&name, internal).await?;
        Ok(name)
    }

    pub async fn published_host_ips(&self, name: &str) -> Result<Vec<String>, EngineError> {
        let inspect = self.inspect_container(name).await?;
        let mut ips = Vec::new();
        if let Some(bindings) = inspect.host_config.and_then(|config| config.port_bindings) {
            for binds in bindings.values().flatten() {
                for bind in binds {
                    if let Some(ip) = bind.host_ip.clone() {
                        ips.push(ip);
                    }
                }
            }
        }
        Ok(ips)
    }

    pub async fn fixture_guard_images(&self) -> Result<(String, String), EngineError> {
        let images = GUARD_IMAGES
            .get_or_try_init(|| async {
                let guard = "vaulte-m2-guard:local".to_string();
                let dns = "vaulte-m2-dns-fake:local".to_string();
                let root = Self::workspace_root();
                build_image_file(&root, &root.join("images/guard/Dockerfile"), &guard)?;
                build_image(&root.join("fixtures/dns-fake"), &dns)?;
                Ok::<_, EngineError>((guard, dns))
            })
            .await?;
        Ok(images.clone())
    }

    pub async fn start_dns_fixture(
        &self,
        image: &str,
        network: &str,
    ) -> Result<String, EngineError> {
        let name = unique_name("vaulte-dns");
        let host_config = HostConfig {
            network_mode: Some(network.to_string()),
            cap_drop: Some(vec!["ALL".into()]),
            cap_add: Some(vec!["NET_BIND_SERVICE".into()]),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            ..Default::default()
        };
        let body = ContainerCreateBody {
            image: Some(image.to_string()),
            host_config: Some(host_config),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(
                    network.to_string(),
                    EndpointSettings::default(),
                )])),
            }),
            ..Default::default()
        };
        let options = CreateContainerOptionsBuilder::default().name(&name).build();
        self.docker.create_container(Some(options), body).await?;
        self.docker.start_container(&name, None).await?;
        self.wait_until_running(&name).await?;
        Ok(name)
    }

    pub async fn start_guard_container(
        &self,
        image: &str,
        egress: &str,
        internal: &str,
        log_dir: &str,
        args: Vec<String>,
    ) -> Result<String, EngineError> {
        let name = unique_name("vaulte-guard");
        let host_config = HostConfig {
            memory: Some(HARDENED_MEMORY_BYTES),
            nano_cpus: Some(HARDENED_CPU_NANOS),
            pids_limit: Some(HARDENED_PIDS),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".into()]),
            cap_add: Some(vec!["NET_BIND_SERVICE".into()]),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            privileged: Some(false),
            network_mode: Some(egress.to_string()),
            binds: Some(vec![format!("{log_dir}:/events")]),
            tmpfs: Some(HashMap::from([(
                "/tmp".into(),
                "rw,noexec,nosuid,nodev,size=16777216".into(),
            )])),
            ..Default::default()
        };
        let body = ContainerCreateBody {
            image: Some(image.to_string()),
            user: Some("65531:65531".into()),
            cmd: Some(args),
            host_config: Some(host_config),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(
                    egress.to_string(),
                    EndpointSettings::default(),
                )])),
            }),
            ..Default::default()
        };
        let options = CreateContainerOptionsBuilder::default().name(&name).build();
        self.docker.create_container(Some(options), body).await?;
        self.docker.start_container(&name, None).await?;
        self.wait_until_running(&name).await?;
        self.connect_container_to_network(&name, internal).await?;
        Ok(name)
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
ready = False
for path in ("/health", "/"):
    try:
        response = urllib.request.urlopen("http://127.0.0.1:8080" + path, timeout=1)
        if 200 <= response.status < 300:
            print("READY", path, response.status)
            ready = True
            break
    except Exception:
        pass
if not ready:
    raise SystemExit(1)
"#,
                )
                .await?;
            if result.succeeded()
                && (result.stdout.contains("READY") || result.stdout.contains("vaulte-hello"))
            {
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
        self.engine
            .remove_container(&self.started.container)
            .await?;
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

pub fn copy_build_context(src: &Path, dest: &Path) -> Result<(), EngineError> {
    copy_filtered(src, dest)
}

fn filtered_build_dir(src: &Path) -> Result<PathBuf, EngineError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dest = std::env::temp_dir().join(format!("vaulte-build-{nanos}"));
    copy_filtered(src, &dest)?;
    Ok(dest)
}

fn copy_filtered(src: &Path, dest: &Path) -> Result<(), EngineError> {
    fs::create_dir_all(dest).map_err(|err| EngineError::Message(err.to_string()))?;
    for entry in fs::read_dir(src).map_err(|err| EngineError::Message(err.to_string()))? {
        let entry = entry.map_err(|err| EngineError::Message(err.to_string()))?;
        let name = entry.file_name();
        let name_text = name.to_string_lossy();
        if skip_build_name(&name_text) {
            continue;
        }
        let from = entry.path();
        let meta =
            fs::symlink_metadata(&from).map_err(|err| EngineError::Message(err.to_string()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let to = dest.join(&name);
        if meta.is_dir() {
            copy_filtered(&from, &to)?;
        } else if meta.is_file() {
            fs::copy(&from, &to).map_err(|err| EngineError::Message(err.to_string()))?;
        }
    }
    Ok(())
}

fn skip_build_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".git"
        || lower == "target"
        || lower == ".vaulte"
        || lower == "__pycache__"
        || lower == ".env"
        || lower.starts_with(".env.")
        || lower == "id_rsa"
        || lower == "id_ed25519"
        || lower == "credentials.json"
        || lower == "secrets.json"
        || lower == "secret.key"
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".age")
        || lower == "data"
        || lower == "logs"
        || lower == "secrets"
        || lower == "age-identity"
        || lower == "run-secrets"
        || lower == "restic-password"
}

fn build_image(context: &Path, tag: &str) -> Result<(), EngineError> {
    build_image_file(context, &context.join("Dockerfile"), tag)
}

fn build_image_file(context: &Path, dockerfile: &Path, tag: &str) -> Result<(), EngineError> {
    let output = Command::new("docker")
        .args([
            "build",
            "-t",
            tag,
            "-f",
            dockerfile.to_str().unwrap_or("Dockerfile"),
            context.to_str().unwrap_or("."),
        ])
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn build_context_keeps_env_and_keys_out() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let src = std::env::temp_dir().join(format!("vaulte-build-src-{nanos}"));
        let dest = std::env::temp_dir().join(format!("vaulte-build-dest-{nanos}"));
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("Dockerfile"), "FROM scratch\n").unwrap();
        fs::write(src.join("app.py"), "print('ok')\n").unwrap();
        fs::write(src.join(".env"), "SECRET=hide-me\n").unwrap();
        fs::write(src.join("server.pem"), "not-a-real-key\n").unwrap();
        fs::write(src.join("id_rsa"), "not-a-real-key\n").unwrap();
        copy_build_context(&src, &dest).unwrap();
        assert!(dest.join("Dockerfile").is_file());
        assert!(dest.join("app.py").is_file());
        assert!(
            !dest.join(".env").exists(),
            ".env entered the build context"
        );
        assert!(
            !dest.join("server.pem").exists(),
            "a key entered the build context"
        );
        assert!(
            !dest.join("id_rsa").exists(),
            "a private key entered the build context"
        );
    }
}
