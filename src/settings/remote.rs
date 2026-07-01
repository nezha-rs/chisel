use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::{TcpListener, UdpSocket};
use thiserror::Error;

const REV_PREFIX: &str = "R:";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Remote {
    pub local_host: String,
    pub local_port: String,
    pub local_proto: String,
    pub remote_host: String,
    pub remote_port: String,
    pub remote_proto: String,
    pub socks: bool,
    pub reverse: bool,
    pub stdio: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RemoteError {
    #[error("Invalid remote")]
    InvalidRemote,
    #[error("Missing ports")]
    MissingPorts,
    #[error("Invalid host")]
    InvalidHost,
    #[error("cross-protocol remotes are not supported yet")]
    CrossProtocol,
    #[error("only TCP SOCKS is supported")]
    SocksUdp,
    #[error("stdio cannot be reversed")]
    StdioReverse,
}

impl Remote {
    pub fn decode(input: &str) -> Result<Self, RemoteError> {
        let mut s = input;
        let reverse = s.starts_with(REV_PREFIX);
        if reverse {
            s = &s[REV_PREFIX.len()..];
        }

        let parts = remote_parts(s);

        if parts.is_empty() || parts.len() >= 5 {
            return Err(RemoteError::InvalidRemote);
        }

        let mut remote = Remote {
            reverse,
            ..Remote::default()
        };

        for (i, p0) in parts.iter().enumerate().rev() {
            let mut p = p0.as_str();
            if i == parts.len() - 1 && p == "socks" {
                remote.socks = true;
                continue;
            }
            if i == 0 && p == "stdio" {
                remote.stdio = true;
                continue;
            }

            let (head, proto) = l4_proto(p);
            p = head;
            if let Some(proto) = proto {
                if remote.remote_port.is_empty() {
                    remote.remote_proto = proto.to_string();
                } else if remote.local_proto.is_empty() {
                    remote.local_proto = proto.to_string();
                }
            }

            if is_port(p) {
                if !remote.socks && remote.remote_port.is_empty() {
                    remote.remote_port = p.to_string();
                }
                remote.local_port = p.to_string();
                continue;
            }

            if !remote.socks && remote.remote_port.is_empty() && remote.local_port.is_empty() {
                return Err(RemoteError::MissingPorts);
            }
            if !is_host(p) {
                return Err(RemoteError::InvalidHost);
            }
            if !remote.socks && remote.remote_host.is_empty() {
                remote.remote_host = p.to_string();
            } else {
                remote.local_host = p.to_string();
            }
        }

        if remote.socks {
            if remote.local_host.is_empty() {
                remote.local_host = "127.0.0.1".to_string();
            }
            if remote.local_port.is_empty() {
                remote.local_port = "1080".to_string();
            }
        } else {
            if remote.local_host.is_empty() {
                remote.local_host = "0.0.0.0".to_string();
            }
            if remote.remote_host.is_empty() {
                remote.remote_host = "127.0.0.1".to_string();
            }
        }

        if remote.remote_proto.is_empty() {
            remote.remote_proto = "tcp".to_string();
        }
        if remote.local_proto.is_empty() {
            remote.local_proto = remote.remote_proto.clone();
        }
        if remote.local_proto != remote.remote_proto {
            return Err(RemoteError::CrossProtocol);
        }
        if remote.socks && remote.remote_proto != "tcp" {
            return Err(RemoteError::SocksUdp);
        }
        if remote.stdio && remote.reverse {
            return Err(RemoteError::StdioReverse);
        }

        Ok(remote)
    }

    pub fn encode(&self) -> String {
        let mut remote = self.clone();
        if remote.local_port.is_empty() {
            remote.local_port = remote.remote_port.clone();
        }
        let local = remote.local();
        let mut dst = remote.remote();
        if remote.remote_proto == "udp" {
            dst.push_str("/udp");
        }
        if remote.reverse {
            format!("R:{local}:{dst}")
        } else {
            format!("{local}:{dst}")
        }
    }

    pub fn local(&self) -> String {
        if self.stdio {
            return "stdio".to_string();
        }
        let host = if self.local_host.is_empty() {
            "0.0.0.0"
        } else {
            &self.local_host
        };
        format!("{host}:{}", self.local_port)
    }

    pub fn remote(&self) -> String {
        if self.socks {
            return "socks".to_string();
        }
        let host = if self.remote_host.is_empty() {
            "127.0.0.1"
        } else {
            &self.remote_host
        };
        format!("{host}:{}", self.remote_port)
    }

    pub fn user_addr(&self) -> String {
        if self.reverse {
            format!("R:{}:{}", self.local_host, self.local_port)
        } else {
            format!("{}:{}", self.remote_host, self.remote_port)
        }
    }

    pub fn can_listen(&self) -> bool {
        match self.local_proto.as_str() {
            "tcp" => TcpListener::bind(self.local())
                .map(|_| true)
                .unwrap_or(false),
            "udp" => UdpSocket::bind(self.local()).map(|_| true).unwrap_or(false),
            _ => false,
        }
    }
}

impl fmt::Display for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        if self.reverse {
            out.push_str(REV_PREFIX);
        }
        out.push_str(
            self.local()
                .strip_prefix("0.0.0.0:")
                .unwrap_or(&self.local()),
        );
        out.push_str("=>");
        out.push_str(
            self.remote()
                .strip_prefix("127.0.0.1:")
                .unwrap_or(&self.remote()),
        );
        if self.remote_proto == "udp" {
            out.push_str("/udp");
        }
        f.write_str(&out)
    }
}

impl Serialize for Remote {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        GoRemote::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Remote {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum WireRemote {
            String(String),
            Object(GoRemote),
        }

        match WireRemote::deserialize(deserializer)? {
            WireRemote::String(s) => Remote::decode(&s).map_err(serde::de::Error::custom),
            WireRemote::Object(remote) => Ok(remote.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoRemote {
    #[serde(rename = "LocalHost")]
    local_host: String,
    #[serde(rename = "LocalPort")]
    local_port: String,
    #[serde(rename = "LocalProto")]
    local_proto: String,
    #[serde(rename = "RemoteHost")]
    remote_host: String,
    #[serde(rename = "RemotePort")]
    remote_port: String,
    #[serde(rename = "RemoteProto")]
    remote_proto: String,
    #[serde(rename = "Socks")]
    socks: bool,
    #[serde(rename = "Reverse")]
    reverse: bool,
    #[serde(rename = "Stdio")]
    stdio: bool,
}

impl From<&Remote> for GoRemote {
    fn from(remote: &Remote) -> Self {
        Self {
            local_host: remote.local_host.clone(),
            local_port: remote.local_port.clone(),
            local_proto: remote.local_proto.clone(),
            remote_host: remote.remote_host.clone(),
            remote_port: remote.remote_port.clone(),
            remote_proto: remote.remote_proto.clone(),
            socks: remote.socks,
            reverse: remote.reverse,
            stdio: remote.stdio,
        }
    }
}

impl From<GoRemote> for Remote {
    fn from(remote: GoRemote) -> Self {
        Self {
            local_host: remote.local_host,
            local_port: remote.local_port,
            local_proto: remote.local_proto,
            remote_host: remote.remote_host,
            remote_port: remote.remote_port,
            remote_proto: remote.remote_proto,
            socks: remote.socks,
            reverse: remote.reverse,
            stdio: remote.stdio,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Remotes(pub Vec<Remote>);

impl Remotes {
    pub fn reversed(&self, reverse: bool) -> Remotes {
        Remotes(
            self.0
                .iter()
                .filter(|r| r.reverse == reverse)
                .cloned()
                .collect(),
        )
    }

    pub fn encode(&self) -> Vec<String> {
        self.0.iter().map(Remote::encode).collect()
    }
}

impl From<Vec<Remote>> for Remotes {
    fn from(value: Vec<Remote>) -> Self {
        Self(value)
    }
}

pub fn l4_proto(input: &str) -> (&str, Option<&str>) {
    let lower = input.to_ascii_lowercase();
    if lower.ends_with("/tcp") || lower.ends_with("/udp") {
        (&input[..input.len() - 4], Some(&input[input.len() - 3..]))
    } else {
        (input, None)
    }
}

fn is_port(input: &str) -> bool {
    input.parse::<u16>().map(|n| n > 0).unwrap_or(false)
}

fn is_host(input: &str) -> bool {
    if input.is_empty() {
        return false;
    }
    if let Some(inner) = input.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty() && !inner.contains(['[', ']']);
    }
    !input.contains([':', '[', ']'])
}

fn remote_parts(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ':' => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            }
            '[' => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
                current.push(c);
                for c in chars.by_ref() {
                    current.push(c);
                    if c == ']' {
                        break;
                    }
                }
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
                if chars.peek() == Some(&':') {
                    chars.next();
                }
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}
