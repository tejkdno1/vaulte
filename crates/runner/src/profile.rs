use std::path::PathBuf;

/// Non-root UID used by the milestone 1 Python fixtures.
pub const RUNTIME_UID: u32 = 65532;
pub const HARDENED_MEMORY_BYTES: i64 = 128 * 1024 * 1024;
pub const HARDENED_CPU_NANOS: i64 = 500_000_000;
pub const HARDENED_PIDS: i64 = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkKind {
    /// Engine 28 isolated gateway. Host has no address on this network.
    IsolatedInternal,
    /// Docker `--internal` without isolated gateway. Host still has a bridge address.
    PlainInternal,
    /// Default bridge. The container can reach the internet and the host gateway.
    Bridge,
}

#[derive(Clone, Debug)]
pub struct BoxProfile {
    pub image: String,
    pub network: NetworkKind,
    pub readonly_rootfs: bool,
    pub noexec_tmp: bool,
    pub drop_all_caps: bool,
    pub no_new_privileges: bool,
    pub mount_docker_socket: bool,
    pub extra_hosts: Vec<String>,
    pub dns: Vec<String>,
    pub env: Vec<String>,
    pub data_dir: Option<PathBuf>,
    pub extra_ro_binds: Vec<String>,
}

impl BoxProfile {
    pub fn hardened(image: impl Into<String>) -> Self {
        Self {
            image: image.into(),
            network: NetworkKind::IsolatedInternal,
            readonly_rootfs: true,
            noexec_tmp: true,
            drop_all_caps: true,
            no_new_privileges: true,
            mount_docker_socket: false,
            extra_hosts: Vec::new(),
            dns: Vec::new(),
            env: Vec::new(),
            data_dir: None,
            extra_ro_binds: Vec::new(),
        }
    }

    pub fn with_ro_bind(mut self, bind: String) -> Self {
        self.extra_ro_binds.push(bind);
        self
    }

    pub fn with_data_dir(mut self, data_dir: PathBuf) -> Self {
        self.data_dir = Some(data_dir);
        self
    }

    pub fn with_dns(mut self, dns: Vec<String>) -> Self {
        self.dns = dns;
        self
    }

    pub fn with_env(mut self, env: Vec<String>) -> Self {
        self.env = env;
        self
    }

    pub fn without_readonly_root(mut self) -> Self {
        self.readonly_rootfs = false;
        self
    }

    pub fn with_network(mut self, network: NetworkKind) -> Self {
        self.network = network;
        self
    }

    pub fn with_exec_tmp(mut self) -> Self {
        self.noexec_tmp = false;
        self
    }

    pub fn with_docker_socket(mut self) -> Self {
        self.mount_docker_socket = true;
        self
    }

    pub fn with_extra_hosts(mut self, extra_hosts: Vec<String>) -> Self {
        self.extra_hosts = extra_hosts;
        self
    }
}
