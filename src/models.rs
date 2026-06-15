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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_label_matches_variant() {
        assert_eq!(Risk::Crit.label(), "CRIT");
        assert_eq!(Risk::High.label(), "HIGH");
        assert_eq!(Risk::Med.label(), "MED");
        assert_eq!(Risk::Low.label(), "LOW");
        assert_eq!(Risk::Safe.label(), "SAFE");
    }

    #[test]
    fn risk_severity_order() {
        assert_eq!(Risk::Crit.severity(), 0);
        assert_eq!(Risk::High.severity(), 1);
        assert_eq!(Risk::Med.severity(), 2);
        assert_eq!(Risk::Low.severity(), 3);
        assert_eq!(Risk::Safe.severity(), 4);
    }

    #[test]
    fn risk_ord_crit_is_minimum() {
        assert!(Risk::Crit < Risk::High);
        assert!(Risk::High < Risk::Med);
        assert!(Risk::Med < Risk::Low);
        assert!(Risk::Low < Risk::Safe);
    }

    #[test]
    fn risk_min_returns_worst() {
        let risks = [Risk::Safe, Risk::Low, Risk::Med, Risk::High, Risk::Crit];
        assert_eq!(risks.iter().copied().min(), Some(Risk::Crit));

        let safe_only = [Risk::Safe, Risk::Safe];
        assert_eq!(safe_only.iter().copied().min(), Some(Risk::Safe));
    }

    #[test]
    fn risk_display() {
        assert_eq!(format!("{}", Risk::Crit), "CRIT");
        assert_eq!(format!("{}", Risk::Safe), "SAFE");
    }

    #[test]
    fn risk_iter_all_variants() {
        let all = Risk::iter();
        assert_eq!(all.len(), 5);
        assert_eq!(all[0], Risk::Crit);
        assert_eq!(all[4], Risk::Safe);
    }

    #[test]
    fn risk_serialize_json() {
        assert_eq!(serde_json::to_string(&Risk::Crit).unwrap(), "\"CRIT\"");
        assert_eq!(serde_json::to_string(&Risk::High).unwrap(), "\"HIGH\"");
        assert_eq!(serde_json::to_string(&Risk::Med).unwrap(), "\"MED\"");
        assert_eq!(serde_json::to_string(&Risk::Low).unwrap(), "\"LOW\"");
        assert_eq!(serde_json::to_string(&Risk::Safe).unwrap(), "\"SAFE\"");
    }

    #[test]
    fn risk_eq_and_clone() {
        let a = Risk::Crit;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn scan_result_default() {
        let sr = ScanResult::default();
        assert!(sr.host.is_empty());
        assert_eq!(sr.port, 0);
        assert!(sr.protocols.is_empty());
        assert!(sr.negotiated.is_none());
        assert!(sr.ciphers.is_empty());
        assert!(sr.certificate.is_none());
        assert!(sr.errors.is_empty());
    }

    #[test]
    fn risk_assessment_serialize() {
        let ra = RiskAssessment {
            level: Risk::High,
            reason: "test reason",
            recommendation: Some("test rec"),
        };
        let json = serde_json::to_value(&ra).unwrap();
        assert_eq!(json["level"], "HIGH");
        assert_eq!(json["reason"], "test reason");
        assert_eq!(json["recommendation"], "test rec");
    }

    #[test]
    fn risk_assessment_no_recommendation() {
        let ra = RiskAssessment {
            level: Risk::Safe,
            reason: "all good",
            recommendation: None,
        };
        let json = serde_json::to_value(&ra).unwrap();
        assert!(json["recommendation"].is_null());
    }

    #[test]
    fn cipher_info_serialize() {
        let ci = CipherInfo {
            name: "TLS_AES_256_GCM_SHA384".to_string(),
            protocol: "TLSv1.3".to_string(),
            bits: 256,
        };
        let json = serde_json::to_value(&ci).unwrap();
        assert_eq!(json["name"], "TLS_AES_256_GCM_SHA384");
        assert_eq!(json["bits"], 256);
    }

    #[test]
    fn cert_info_serialize() {
        let ci = CertInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=CA".to_string(),
            not_before: "2024-01-01T00:00:00Z".to_string(),
            not_after: "2025-01-01T00:00:00Z".to_string(),
            sig_algorithm: "sha256WithRSAEncryption".to_string(),
            key_type: "RSA".to_string(),
            key_size: 2048,
            san: vec!["example.com".to_string(), "*.example.com".to_string()],
        };
        let json = serde_json::to_value(&ci).unwrap();
        assert_eq!(json["key_size"], 2048);
        assert_eq!(json["san"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn analysis_serialize_overall_risk_none() {
        let analysis = Analysis {
            host: "example.com".to_string(),
            port: 443,
            scan_time: "2024-01-01 00:00:00 UTC".to_string(),
            protocols: vec![],
            cipher_analyses: vec![],
            cert_analysis: None,
            recommendations: vec![],
            overall_risk: None,
        };
        let json = serde_json::to_value(&analysis).unwrap();
        assert!(json["overall_risk"].is_null());
    }
}
