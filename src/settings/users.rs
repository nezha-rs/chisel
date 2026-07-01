use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use super::parse_auth;

#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub pass: String,
    pub addrs: Vec<Regex>,
}

impl User {
    pub fn has_access(&self, addr: &str) -> bool {
        self.addrs.iter().any(|r| r.is_match(addr))
    }
}

#[derive(Debug, Default, Clone)]
pub struct UserIndex {
    users: HashMap<String, User>,
}

impl UserIndex {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let text = fs::read_to_string(path.as_ref()).map_err(|err| {
            anyhow::anyhow!(
                "Failed to read auth file: {}, error: {}",
                path.as_ref().display(),
                err
            )
        })?;
        Self::from_json(&text)
    }

    pub fn from_json(input: &str) -> anyhow::Result<Self> {
        let raw: HashMap<String, Vec<String>> =
            serde_json::from_str(input).map_err(|err| anyhow::anyhow!("Invalid JSON: {err}"))?;
        let mut index = UserIndex::default();
        let allow_all = Regex::new("").expect("valid allow-all regex");
        for (auth, remotes) in raw {
            let (name, pass) = parse_auth(&auth);
            if name.is_empty() {
                anyhow::bail!("Invalid user:pass string");
            }
            let mut addrs = Vec::new();
            for remote in remotes {
                if remote.is_empty() || remote == "*" {
                    addrs.push(allow_all.clone());
                } else {
                    addrs.push(
                        Regex::new(&remote)
                            .map_err(|_| anyhow::anyhow!("Invalid address regex"))?,
                    );
                }
            }
            index.add(User { name, pass, addrs });
        }
        Ok(index)
    }

    pub fn add(&mut self, user: User) {
        self.users.insert(user.name.clone(), user);
    }

    pub fn get(&self, name: &str) -> Option<&User> {
        self.users.get(name)
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct UsersFile(HashMap<String, Vec<String>>);
