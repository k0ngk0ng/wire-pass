use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompartmentId {
    Critical,
    Daily,
    Agent,
}

impl CompartmentId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Daily => "daily",
            Self::Agent => "agent",
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::Critical, Self::Daily, Self::Agent]
    }
}

impl fmt::Display for CompartmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompartmentId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "daily" => Ok(Self::Daily),
            "agent" => Ok(Self::Agent),
            other => Err(format!("unknown compartment: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTier {
    Standard,
    Elevated,
    HardwareOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Login,
    ApiToken,
    SshKey,
    Passkey,
    SecureNote,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
}

impl KdfParams {
    pub fn standard() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 2,
            salt_b64: String::new(),
        }
    }
}
