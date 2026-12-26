use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Record,
    Enforce,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub mode: Mode,
    pub allow_hosts: BTreeSet<(String, u16)>,
    pub allow_raw: BTreeSet<(Ipv4Addr, u16)>,
    pub allow_private_answers: bool,
    pub forward_unapproved: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allow: bool,
    pub reason: String,
}

impl Policy {
    pub fn host_allowed(&self, host: &str, port: u16) -> bool {
        let host = normalize_host(host);
        match self.mode {
            Mode::Record => self.allow_hosts.contains(&(host, port)),
            Mode::Enforce => self.allow_hosts.contains(&(host, port)),
        }
    }

    pub fn name_approved(&self, name: &str) -> bool {
        let name = normalize_host(name);
        self.allow_hosts.iter().any(|(host, _)| host == &name)
    }

    pub fn should_simulate(&self, host: &str, port: u16) -> bool {
        if self.mode != Mode::Record {
            return false;
        }
        if host.parse::<IpAddr>().is_ok() {
            return false;
        }
        !self.host_allowed(host, port)
    }

    pub fn raw_allowed(&self, ip: Ipv4Addr, port: u16) -> bool {
        self.allow_raw.contains(&(ip, port))
    }

    pub fn decide_destination(&self, host: &str, port: u16) -> Decision {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return self.decide_raw(ip, port);
        }
        if host.parse::<IpAddr>().is_ok() {
            return Decision {
                allow: false,
                reason: "IPv6 destinations are blocked".into(),
            };
        }
        if self.should_simulate(host, port) {
            return Decision {
                allow: true,
                reason: format!("test mode local answer {host}:{port}"),
            };
        }
        if !self.host_allowed(host, port) {
            return Decision {
                allow: false,
                reason: format!("unapproved host {host}:{port}"),
            };
        }
        Decision {
            allow: true,
            reason: match self.mode {
                Mode::Record => format!("approved host {host}:{port}"),
                Mode::Enforce => format!("approved host {host}:{port}"),
            },
        }
    }

    pub fn decide_raw(&self, ip: Ipv4Addr, port: u16) -> Decision {
        if let Some(reason) = blocked_address_reason(ip) {
            return Decision {
                allow: false,
                reason,
            };
        }
        if self.raw_allowed(ip, port) {
            return Decision {
                allow: true,
                reason: format!("approved raw forward {ip}:{port}"),
            };
        }
        Decision {
            allow: false,
            reason: format!("raw IP not approved {ip}:{port}"),
        }
    }

    pub fn decide_resolved(&self, host: &str, ip: Ipv4Addr) -> Decision {
        if self.allow_private_answers {
            return Decision {
                allow: true,
                reason: format!("private-answer check removed for {host}"),
            };
        }
        if let Some(reason) = blocked_address_reason(ip) {
            return Decision {
                allow: false,
                reason: format!("{reason} for {host}"),
            };
        }
        Decision {
            allow: true,
            reason: format!("public address {ip} for {host}"),
        }
    }

    pub fn decide_dns_query(&self, name: &str) -> Decision {
        if name.parse::<IpAddr>().is_ok() {
            return Decision {
                allow: false,
                reason: "DNS query for a raw address is refused".into(),
            };
        }
        let name = normalize_host(name);
        if self.mode == Mode::Record && !self.name_approved(&name) {
            return Decision {
                allow: true,
                reason: format!("test mode local DNS {name}"),
            };
        }
        let approved = self.name_approved(&name);
        if approved || (self.mode == Mode::Enforce && self.forward_unapproved) {
            Decision {
                allow: true,
                reason: if approved {
                    format!("approved name {name}")
                } else {
                    format!("unapproved DNS forward allowed for {name}")
                },
            }
        } else {
            Decision {
                allow: false,
                reason: format!("unapproved name {name}; query not forwarded"),
            }
        }
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn blocked_address_reason(ip: Ipv4Addr) -> Option<String> {
    let octets = ip.octets();
    if ip == Ipv4Addr::new(169, 254, 169, 254) || ip == Ipv4Addr::new(169, 254, 170, 2) {
        return Some(format!("cloud metadata address {ip}"));
    }
    if ip.is_loopback() {
        return Some(format!("loopback address {ip}"));
    }
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || octets[0] == 0 {
        return Some(format!("non-public address {ip}"));
    }
    if ip.is_link_local() {
        return Some(format!("link-local address {ip}"));
    }
    if ip.is_private() {
        return Some(format!("private address {ip}"));
    }
    if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
        return Some(format!("shared address space {ip}"));
    }
    if octets[0] == 192 && octets[1] == 168 && octets[2] == 65 {
        return Some(format!("Docker Desktop gateway range {ip}"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_is_blocked() {
        assert!(blocked_address_reason(Ipv4Addr::new(169, 254, 169, 254)).is_some());
    }

    #[test]
    fn public_address_is_allowed() {
        assert!(blocked_address_reason(Ipv4Addr::new(1, 1, 1, 1)).is_none());
    }
}
