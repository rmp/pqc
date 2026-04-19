use serde::Serialize;
use std::fmt;

// ---------------------------------------------------------------------------
// Risk level
// ---------------------------------------------------------------------------

/// Risk severity ordered so that CRIT < HIGH < MED < LOW < SAFE.
/// `min()` over a collection therefore returns the worst risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Risk {
    #[serde(rename = "CRIT")]
    Crit,
    #[serde(rename = "HIGH")]
    High,
    #[serde(rename = "MED")]
    Med,
    #[serde(rename = "LOW")]
    Low,
    #[serde(rename = "SAFE")]
    Safe,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::Crit => "CRIT",
            Risk::High => "HIGH",
            Risk::Med => "MED",
            Risk::Low => "LOW",
            Risk::Safe => "SAFE",
        }
    }

    pub fn severity(self) -> u8 {
        match self {
            Risk::Crit => 0,
            Risk::High => 1,
            Risk::Med => 2,
            Risk::Low => 3,
            Risk::Safe => 4,
        }
    }

    pub fn iter() -> &'static [Risk] {
        &[Risk::Crit, Risk::High, Risk::Med, Risk::Low, Risk::Safe]
    }
}

impl PartialOrd for Risk {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Risk {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.severity().cmp(&other.severity())
    }
}

impl fmt::Display for Risk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

// ---------------------------------------------------------------------------
// Core assessment + scan types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize)]
pub struct RiskAssessment {
    pub level: Risk,
    pub reason: &'static str,
    pub recommendation: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CipherInfo {
    pub name: String,
    pub protocol: String,
    pub bits: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub sig_algorithm: String,
    pub key_type: String,
    pub key_size: u32,
    pub san: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ScanResult {
    pub host: String,
    pub port: u16,
    pub protocols: std::collections::HashMap<String, bool>,
    pub negotiated: Option<CipherInfo>,
    pub ciphers: Vec<CipherInfo>,
    pub certificate: Option<CertInfo>,
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// Analysis types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ComponentRisk {
    pub component: &'static str,
    pub value: String,
    pub assessment: RiskAssessment,
}

#[derive(Debug, Clone, Serialize)]
pub struct CipherAnalysis {
    pub name: String,
    pub protocol: String,
    pub bits: u32,
    pub key_exchange: ComponentRisk,
    pub authentication: ComponentRisk,
    pub encryption: ComponentRisk,
    pub mac: ComponentRisk,
    pub is_negotiated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertAnalysis {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub san: Vec<String>,
    pub key_risk: ComponentRisk,
    pub sig_risk: ComponentRisk,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolRisk {
    pub protocol: String,
    pub supported: bool,
    pub assessment: Option<RiskAssessment>,
}

#[derive(Debug, Serialize)]
pub struct Analysis {
    pub host: String,
    pub port: u16,
    pub scan_time: String,
    pub protocols: Vec<ProtocolRisk>,
    pub cipher_analyses: Vec<CipherAnalysis>,
    pub cert_analysis: Option<CertAnalysis>,
    pub recommendations: Vec<RiskAssessment>,
    pub overall_risk: Option<Risk>,
}
