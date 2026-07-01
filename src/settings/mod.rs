mod remote;
#[cfg(feature = "server")]
mod users;

pub use remote::{Remote, RemoteError, Remotes, l4_proto};
#[cfg(feature = "server")]
pub use users::{User, UserIndex};

use serde::{Deserialize, Serialize};

pub fn parse_auth(auth: &str) -> (String, String) {
    match auth.split_once(':') {
        Some((user, pass)) => (user.to_string(), pass.to_string()),
        None => (String::new(), String::new()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "Remotes")]
    pub remotes: Remotes,
}

impl Config {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("config contains only infallible serde values")
    }

    pub fn decode(input: &[u8]) -> anyhow::Result<Self> {
        serde_json::from_slice(input).map_err(|_| anyhow::anyhow!("Invalid JSON config"))
    }
}
