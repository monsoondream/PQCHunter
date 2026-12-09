//! CycloneDX 1.6 CBOM writer, and reader for network-service CBOMs (1.6, 1.7).

#![forbid(unsafe_code)]

pub mod read;

use pqchunter_core::{
    redact_text, redact_value, CertRecord, CollectorOutput, ConfigObservation, CryptoFinding,
    ReferencedArtifact, RiskAssessment, RiskCategory, ScanError, Verdict,
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDx16Bom {
    pub bom_format: &'static str,
    pub spec_version: &'static str,
    pub serial_number: String,
    pub version: u32,
    pub metadata: CdxMetadata,
    pub components: Vec<CdxComponent>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<CdxDependency>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxMetadata {
    pub timestamp: String,
    pub tools: CdxTools,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<CdxComponent>,
}

#[derive(Debug, Serialize)]
pub struct CdxTools {
    pub components: Vec<CdxComponent>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxComponent {
    #[serde(rename = "type")]
    pub component_type: &'static str,
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<Vec<CdxProperty>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CdxEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto_properties: Option<CdxCryptoProperties>,
}

#[derive(Debug, Serialize)]
pub struct CdxProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Serialize)]
pub struct CdxEvidence {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub occurrences: Vec<CdxOccurrence>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxOccurrence {
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_context: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxCryptoProperties {
    pub asset_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_properties: Option<CdxAlgorithmProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_properties: Option<CdxCertificateProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxAlgorithmProperties {
    pub primitive: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_set_identifier: Option<String>,
    // External CycloneDX 1.6 schema key; the name is fixed by the standard.
    #[serde(rename = "nistQuantumSecurityLevel", skip_serializing_if = "Option::is_none")]
    pub quantum_security_level: Option<u8>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxCertificateProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_format: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxDependency {
    #[serde(rename = "ref")]
    pub bom_ref: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
}

fn sanitize_ref(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// Text read from a scanned file (names, paths, certificate names), masked like setting values:
/// a file can put anything in them, including a private key.
fn safe(text: &str) -> String {
    redact_text(text).into_owned()
}

fn category_slug(cat: RiskCategory) -> &'static str {
    match cat {
        RiskCategory::ResidualOrWeakCryptoTriage => "residual-or-weak-crypto-triage",
        RiskCategory::TlsAndKeyEstablishmentHardening => "tls-and-key-establishment-hardening",
        RiskCategory::CredentialsAndSigningMigration => "credentials-and-signing-migration",
        RiskCategory::PqcBelowPolicyLevel => "pqc-below-policy-level",
        RiskCategory::ClassicalInterim => "classical-interim",
        RiskCategory::PolicyApprovedPrimitive => "policy-approved-primitive",
        RiskCategory::Inventory => "inventory",
    }
}

fn property(name: &str, value: String) -> CdxProperty {
    CdxProperty { name: String::from(name), value }
}

/// CBOM value of a verdict: `pass`, `interim`, `fail`, `info`, `not-rated`.
fn verdict_slug(v: Verdict) -> String {
    v.label().to_ascii_lowercase().replace(' ', "-")
}

/// The finding message: always starts with the verdict label, never contains a secret.
fn message(risk: &RiskAssessment) -> String {
    let text = redact_text(&risk.rationale);
    let label = risk.verdict.label();
    if text.starts_with(label) {
        text.into_owned()
    } else {
        format!("{label}: {text}")
    }
}

/// Risk properties. `Info` and `NotRated` items are not rated, so they carry the verdict only:
/// no category, level or compliance claim.
fn risk_properties(risk: &RiskAssessment) -> Vec<CdxProperty> {
    let mut props = vec![property("pqchunter:verdict", verdict_slug(risk.verdict))];
    if risk.verdict.is_rated() {
        props.push(property("pqchunter:risk_category", String::from(category_slug(risk.category))));
        props.push(property("pqchunter:quantum_security_level", risk.quantum_security_level.to_string()));
        props.push(property("pqchunter:policy_compliant", risk.policy_compliant.to_string()));
    }
    if let Some(best) = risk.best_offered {
        props.push(property("pqchunter:best_offered", verdict_slug(best)));
    }
    for (i, line) in risk.advisory.iter().enumerate() {
        props.push(property(&format!("pqchunter:advisory_{i}"), line.clone()));
    }
    if let Some(fix) = &risk.fix {
        props.push(property("pqchunter:fix_target", fix.target.clone()));
        if let Some(interim) = &fix.interim {
            props.push(property("pqchunter:fix_interim", interim.clone()));
        }
    }
    props.extend(risk.facts.iter().map(|(name, value)| property(&format!("pqchunter:{name}"), value.clone())));
    props
}

fn map_crypto_finding(idx: usize, f: &CryptoFinding) -> CdxComponent {
    let bom_ref = format!("crypto/algo/{}-{}", sanitize_ref(&f.algorithm_name), idx);
    let msg = message(&f.risk);
    let mut props = risk_properties(&f.risk);
    props.push(CdxProperty {
        name: String::from("pqchunter:finding_id"),
        value: f.id.clone(),
    });

    CdxComponent {
        component_type: "cryptographic-asset",
        bom_ref: Some(bom_ref),
        name: safe(&f.algorithm_name),
        version: None,
        description: Some(msg),
        properties: Some(props),
        evidence: Some(CdxEvidence {
            occurrences: vec![CdxOccurrence {
                location: safe(&f.location),
                line: f.line,
                offset: f.offset,
                additional_context: None,
            }],
        }),
        crypto_properties: Some(CdxCryptoProperties {
            asset_type: "algorithm",
            oid: f.oid.clone(),
            algorithm_properties: Some(CdxAlgorithmProperties {
                primitive: f.primitive.clone(),
                parameter_set_identifier: f.parameter_set.clone(),
                quantum_security_level: f.risk.verdict.is_rated().then_some(f.risk.quantum_security_level),
            }),
            certificate_properties: None,
        }),
    }
}

fn map_config_observation(idx: usize, obs: &ConfigObservation) -> CdxComponent {
    let bom_ref = format!("config/obs/{}-{}", sanitize_ref(&obs.directive), idx);
    let value = redact_value(&obs.directive, &obs.value);
    let mut props = risk_properties(&obs.risk);
    let (file, directive) = (safe(&obs.source_file), safe(&obs.directive));
    props.push(property("pqchunter:directive", directive.clone()));
    props.push(property("pqchunter:value", value.clone().into_owned()));

    CdxComponent {
        component_type: "file",
        bom_ref: Some(bom_ref),
        name: format!("{file} ({directive})"),
        version: None,
        description: Some(message(&obs.risk)),
        properties: Some(props),
        evidence: Some(CdxEvidence {
            occurrences: vec![CdxOccurrence {
                location: file,
                line: obs.line,
                offset: None,
                additional_context: Some(format!("{directive} = {value}")),
            }],
        }),
        crypto_properties: None,
    }
}

fn map_cert_record(idx: usize, cert: &CertRecord) -> CdxComponent {
    let bom_ref = format!("crypto/cert/{}-{}", sanitize_ref(&cert.serial_hex), idx);
    let mut props = risk_properties(&cert.risk);
    props.push(CdxProperty {
        name: String::from("pqchunter:is_ca"),
        value: cert.is_ca.to_string(),
    });
    props.push(CdxProperty {
        name: String::from("pqchunter:public_key_oid"),
        value: cert.public_key_oid.clone(),
    });

    CdxComponent {
        component_type: "cryptographic-asset",
        bom_ref: Some(bom_ref),
        name: safe(&cert.subject),
        version: None,
        description: Some(message(&cert.risk)),
        properties: Some(props),
        evidence: Some(CdxEvidence {
            occurrences: vec![CdxOccurrence {
                location: safe(&cert.source_file),
                line: None,
                offset: None,
                additional_context: Some(format!("issuer={}", safe(&cert.issuer))),
            }],
        }),
        crypto_properties: Some(CdxCryptoProperties {
            asset_type: "certificate",
            oid: Some(cert.public_key_oid.clone()),
            algorithm_properties: None,
            certificate_properties: Some(CdxCertificateProperties {
                subject_name: Some(safe(&cert.subject)),
                issuer_name: Some(safe(&cert.issuer)),
                certificate_format: Some(String::from("X.509")),
            }),
        }),
    }
}

fn map_referenced_artifact(idx: usize, art: &ReferencedArtifact) -> CdxComponent {
    let bom_ref = format!("artifact/ref/{}-{}", sanitize_ref(&art.role), idx);
    CdxComponent {
        component_type: "file",
        bom_ref: Some(bom_ref),
        name: safe(&art.path),
        version: None,
        description: Some(format!(
            "Referenced artifact (role={}, exists_on_disk={})",
            art.role, art.exists_on_disk
        )),
        properties: Some(vec![
            CdxProperty {
                name: String::from("pqchunter:role"),
                value: art.role.clone(),
            },
            CdxProperty {
                name: String::from("pqchunter:exists_on_disk"),
                value: art.exists_on_disk.to_string(),
            },
        ]),
        evidence: Some(CdxEvidence {
            occurrences: vec![CdxOccurrence {
                location: safe(&art.path),
                line: None,
                offset: None,
                additional_context: None,
            }],
        }),
        crypto_properties: None,
    }
}

fn next_id(seq: &mut usize) -> usize {
    *seq += 1;
    *seq
}

/// The CBOM as a string. Prefer `write_cyclonedx_1_6` for large scans: it does not hold the text in memory.
pub fn collector_outputs_to_cyclonedx_1_6(
    target_name: &str,
    outputs: &[CollectorOutput],
    serial_number: &str,
    timestamp_iso8601: &str,
    tool_version: &str,
    system: &[(String, String)],
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&build_bom(target_name, outputs, serial_number, timestamp_iso8601, tool_version, system))
}

/// Writes the CBOM straight to `w` (pretty JSON). Pass a buffered writer.
pub fn write_cyclonedx_1_6<W: std::io::Write>(
    w: W,
    target_name: &str,
    outputs: &[CollectorOutput],
    serial_number: &str,
    timestamp_iso8601: &str,
    tool_version: &str,
    system: &[(String, String)],
) -> Result<(), serde_json::Error> {
    serde_json::to_writer_pretty(w, &build_bom(target_name, outputs, serial_number, timestamp_iso8601, tool_version, system))
}

fn build_bom(
    target_name: &str,
    outputs: &[CollectorOutput],
    serial_number: &str,
    timestamp_iso8601: &str,
    tool_version: &str,
    system: &[(String, String)],
) -> CycloneDx16Bom {
    let mut components: Vec<CdxComponent> = Vec::new();
    // One counter for the whole report, so every bom-ref is unique.
    let mut seq = 0usize;
    let mut deps: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();

    for (out_idx, out) in outputs.iter().enumerate() {
        let col_ref = format!("collector/{}-{}", sanitize_ref(&out.collector_id), out_idx);
        let mut provides = Vec::new();
        let mut depends_on = Vec::new();

        for f in &out.crypto_findings {
            let c = map_crypto_finding(next_id(&mut seq), f);
            provides.extend(c.bom_ref.clone());
            components.push(c);
        }

        for obs in &out.config_observations {
            let c = map_config_observation(next_id(&mut seq), obs);
            depends_on.extend(c.bom_ref.clone());
            components.push(c);
        }

        for cert in &out.certificates {
            let c = map_cert_record(next_id(&mut seq), cert);
            depends_on.extend(c.bom_ref.clone());
            components.push(c);
        }

        for art in &out.referenced_artifacts {
            let c = map_referenced_artifact(next_id(&mut seq), art);
            depends_on.extend(c.bom_ref.clone());
            components.push(c);
        }

        let err_count = out.errors.len();
        let mut col_props = vec![CdxProperty {
            name: String::from("pqchunter:error_count"),
            value: err_count.to_string(),
        }];
        for (e_idx, ScanError { path, message }) in out.errors.iter().enumerate() {
            col_props.push(CdxProperty {
                name: format!("pqchunter:error_{e_idx}"),
                value: redact_text(&format!("{path}: {message}")).into_owned(),
            });
        }

        components.push(CdxComponent {
            component_type: "application",
            bom_ref: Some(col_ref.clone()),
            name: out.collector_id.clone(),
            version: None,
            description: Some(String::from("pqchunter collector output scope")),
            properties: Some(col_props),
            evidence: None,
            crypto_properties: None,
        });

        deps.insert(col_ref, (provides, depends_on));
    }

    let dependencies: Vec<CdxDependency> = deps
        .into_iter()
        .map(|(bom_ref, (provides, depends_on))| CdxDependency {
            bom_ref,
            provides,
            depends_on,
        })
        .collect();

    CycloneDx16Bom {
        bom_format: "CycloneDX",
        spec_version: "1.6",
        serial_number: serial_number.to_string(),
        version: 1,
        metadata: CdxMetadata {
            timestamp: timestamp_iso8601.to_string(),
            tools: CdxTools {
                components: vec![CdxComponent {
                    component_type: "application",
                    bom_ref: None,
                    name: String::from("pqchunter"),
                    version: Some(tool_version.to_string()),
                    description: None,
                    properties: None,
                    evidence: None,
                    crypto_properties: None,
                }],
            },
            component: Some(CdxComponent {
                component_type: "device",
                bom_ref: None,
                name: target_name.to_string(),
                version: None,
                description: None,
                // The per-program summary: what was found on the scanned system and its result.
                properties: (!system.is_empty())
                    .then(|| system.iter().map(|(name, value)| CdxProperty { name: name.clone(), value: value.clone() }).collect()),
                evidence: None,
                crypto_properties: None,
            }),
        },
        components,
        dependencies,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_valid_cyclonedx_1_6_envelope() {
        let out = CollectorOutput {
            collector_id: "test-collector".into(),
            ..Default::default()
        };
        let json = collector_outputs_to_cyclonedx_1_6(
            "test-host",
            &[out],
            "urn:uuid:00000000-0000-4000-8000-000000000000",
            "2026-12-04T00:00:00Z",
            "1.0.0",
            &[(String::from("pqchunter:program_0"), String::from("nginx: PASS (1 PASS)"))],
        )
        .expect("serialize");
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["metadata"]["component"]["properties"][0]["value"], "nginx: PASS (1 PASS)");
        assert!(json.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(json.contains("\"specVersion\": \"1.6\""));
    }

    fn risk(verdict: Verdict, text: &str) -> RiskAssessment {
        RiskAssessment { category: RiskCategory::TlsAndKeyEstablishmentHardening, verdict, ..RiskAssessment::info(text) }
    }

    fn sample_output(id: &str) -> CollectorOutput {
        CollectorOutput {
            collector_id: id.into(),
            program: String::new(),
            crypto_findings: vec![CryptoFinding {
                id: "rsa@/bin/x".into(),
                algorithm_name: "RSA".into(),
                primitive: "pke".into(),
                parameter_set: None,
                oid: Some("1.2.840.113549.1.1.1".into()),
                risk: risk(Verdict::Info, "found"),
                location: "/bin/x".into(),
                offset: Some(16),
                line: None,
            }],
            config_observations: vec![
                ConfigObservation {
                    source_file: "/etc/app.conf".into(),
                    line: Some(3),
                    directive: "primary_conninfo".into(),
                    value: "host=db password=TopSecret42 sslmode=verify-full".into(),
                    risk: risk(Verdict::Fail, "no TLS 1.3"),
                },
                ConfigObservation {
                    source_file: "/etc/app.conf".into(),
                    line: Some(4),
                    directive: "db_password".into(),
                    value: "TopSecret42".into(),
                    risk: risk(Verdict::Info, "recorded"),
                },
                ConfigObservation {
                    source_file: "/etc/app.conf".into(),
                    line: Some(5),
                    directive: "ssl_ciphers".into(),
                    value: "HIGH:!aNULL".into(),
                    risk: RiskAssessment::not_rated("built-in list"),
                },
            ],
            certificates: vec![],
            referenced_artifacts: vec![ReferencedArtifact {
                path: "/etc/ssl/ca.pem".into(),
                role: "ca-bundle".into(),
                exists_on_disk: true,
            }],
            errors: vec![ScanError { path: "/etc/x".into(), message: "url https://u:TopSecret42@h".into() }],
            files_read: 0,
            read_files: Vec::new(),
        }
    }

    fn build(outputs: &[CollectorOutput]) -> serde_json::Value {
        let json = collector_outputs_to_cyclonedx_1_6(
            "host", outputs, "urn:uuid:00000000-0000-4000-8000-000000000000", "2026-12-04T00:00:00Z", "1.0.0", &[],
        )
        .expect("serialize");
        assert!(!json.contains("TopSecret42"), "secret leaked into the report");
        serde_json::from_str(&json).expect("valid JSON")
    }

    #[test]
    fn bom_refs_are_unique_and_dependencies_resolve() {
        let bom = build(&[sample_output("a"), sample_output("a"), sample_output("b")]);
        let refs: Vec<&str> = bom["components"].as_array().unwrap().iter()
            .filter_map(|c| c["bom-ref"].as_str()).collect();
        let unique: std::collections::BTreeSet<&str> = refs.iter().copied().collect();
        assert_eq!(unique.len(), refs.len(), "duplicate bom-ref");
        for dep in bom["dependencies"].as_array().unwrap() {
            assert!(unique.contains(dep["ref"].as_str().unwrap()));
            for key in ["provides", "dependsOn"] {
                for r in dep[key].as_array().into_iter().flatten() {
                    assert!(unique.contains(r.as_str().unwrap()), "dangling ref {r}");
                }
            }
        }
    }

    #[test]
    fn messages_start_with_label_and_info_has_no_compliance_claim() {
        let bom = build(&[sample_output("a")]);
        for c in bom["components"].as_array().unwrap() {
            let Some(props) = c["properties"].as_array() else { continue };
            let get = |n: &str| props.iter().find(|p| p["name"] == n).map(|p| p["value"].as_str().unwrap().to_string());
            let Some(verdict) = get("pqchunter:verdict") else { continue };
            let desc = c["description"].as_str().unwrap();
            assert!(desc.starts_with(&verdict.to_ascii_uppercase().replace("NOT-RATED", "NOT RATED")), "{desc}");
            let unrated = verdict == "info" || verdict == "not-rated";
            for claim in ["policy_compliant", "quantum_security_level", "risk_category"] {
                assert_eq!(unrated, get(&format!("pqchunter:{claim}")).is_none(), "{claim}");
            }
        }
    }

    #[test]
    fn report_states_no_confidence_or_level_it_cannot_prove() {
        let json = build(&[sample_output("a")]).to_string();
        assert!(!json.contains("confidence"), "confidence numbers have no measured basis");
        assert!(!json.contains("nistQuantumSecurityLevel"), "an item that is not rated carries no level");
    }

    /// The `properties` of a component as a name -> value map.
    fn props(c: &serde_json::Value) -> BTreeMap<String, String> {
        let list = c["properties"].as_array().expect("properties");
        list.iter().map(|p| (p["name"].as_str().unwrap().into(), p["value"].as_str().unwrap().into())).collect()
    }

    fn finding(name: &str, risk: RiskAssessment) -> CryptoFinding {
        CryptoFinding {
            id: format!("{name}@/bin/y"),
            algorithm_name: name.into(),
            primitive: "kem".into(),
            parameter_set: Some("1024".into()),
            oid: None,
            risk,
            location: "/bin/y".into(),
            offset: None,
            line: Some(7),
        }
    }

    fn one_output(findings: Vec<CryptoFinding>, certificates: Vec<CertRecord>) -> CollectorOutput {
        CollectorOutput { collector_id: "Col One".into(), crypto_findings: findings, certificates, ..Default::default() }
    }

    #[test]
    fn rated_finding_carries_category_level_advisory_and_both_fixes() {
        let risk = pqchunter_core::classify_key_exchange_groups("MLKEM1024:X25519", pqchunter_core::ListDialect::OpenSslGroups);
        let bom = build(&[one_output(vec![finding("ML KEM/1024", risk.clone())], vec![])]);
        let c = &bom["components"][0];
        assert_eq!(c["bom-ref"], "crypto/algo/ml-kem-1024-1");
        assert_eq!(c["description"], risk.rationale.as_str());
        assert_eq!(c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0);
        assert_eq!(c["evidence"]["occurrences"][0]["line"], 7);
        let p = props(c);
        assert_eq!(p["pqchunter:verdict"], "fail");
        assert_eq!(p["pqchunter:best_offered"], "pass");
        assert_eq!(p["pqchunter:risk_category"], "tls-and-key-establishment-hardening");
        assert_eq!(p["pqchunter:policy_compliant"], "false");
        assert_eq!(p["pqchunter:advisory_0"], risk.advisory[0]);
        assert_eq!(p["pqchunter:advisory_1"], risk.advisory[1]);
        let fix = risk.fix.expect("fail has a fix");
        assert_eq!(p["pqchunter:fix_target"], fix.target);
        assert_eq!(p["pqchunter:fix_interim"], fix.interim.expect("fail has an interim step"));
        assert_eq!(bom["components"][1]["bom-ref"], "collector/col-one-0");
    }

    #[test]
    fn interim_finding_has_a_target_but_no_interim_step() {
        let risk = pqchunter_core::classify_key_exchange_groups("SecP384r1MLKEM1024", pqchunter_core::ListDialect::OpenSslGroups);
        let bom = build(&[one_output(vec![finding("hybrid", risk)], vec![])]);
        let c = &bom["components"][0];
        assert_eq!(c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 5);
        let p = props(c);
        assert_eq!((p["pqchunter:verdict"].as_str(), p["pqchunter:risk_category"].as_str()), ("interim", "classical-interim"));
        assert_eq!(p["pqchunter:quantum_security_level"], "5");
        assert!(p.contains_key("pqchunter:fix_target") && !p.contains_key("pqchunter:fix_interim"));
        assert!(!p.contains_key("pqchunter:best_offered"));
    }

    #[test]
    fn every_category_has_its_own_slug() {
        let cases = [
            (RiskCategory::ResidualOrWeakCryptoTriage, "residual-or-weak-crypto-triage"),
            (RiskCategory::TlsAndKeyEstablishmentHardening, "tls-and-key-establishment-hardening"),
            (RiskCategory::CredentialsAndSigningMigration, "credentials-and-signing-migration"),
            (RiskCategory::PqcBelowPolicyLevel, "pqc-below-policy-level"),
            (RiskCategory::ClassicalInterim, "classical-interim"),
            (RiskCategory::PolicyApprovedPrimitive, "policy-approved-primitive"),
            (RiskCategory::Inventory, "inventory"),
        ];
        for (cat, slug) in cases {
            let p = risk_properties(&RiskAssessment::rated(Verdict::Pass, cat, 5, "x"));
            let got = p.iter().find(|p| p.name == "pqchunter:risk_category").map(|p| p.value.as_str());
            assert_eq!(got, Some(slug));
        }
    }

    #[test]
    fn text_from_scanned_files_never_carries_a_private_key() {
        let key = "-----BEGIN PRIVATE KEY-----MII";
        let mut out = sample_output("k");
        out.crypto_findings[0].algorithm_name = key.into();
        out.crypto_findings[0].location = key.into();
        out.config_observations[2].source_file = key.into();
        out.config_observations[2].directive = key.into();
        out.referenced_artifacts[0].path = format!("/etc/ssh/{key}");
        out.certificates.push(CertRecord {
            source_file: key.into(),
            subject: key.into(),
            issuer: key.into(),
            serial_hex: "01".into(),
            public_key_oid: "1.2.840.10045.2.1".into(),
            public_key: "EC P-384".into(),
            signature_algorithm: "ecdsa-with-SHA384".into(),
            is_ca: false,
            risk: RiskAssessment::not_rated("x"),
        });
        let bom = collector_outputs_to_cyclonedx_1_6("t", &[out], "urn:uuid:0", "t", "0", &[]).unwrap();
        assert!(!bom.to_ascii_uppercase().contains("PRIVATE KEY-----"), "{bom}");
    }

    #[test]
    fn certificates_become_certificate_assets() {
        let cert = CertRecord {
            source_file: "/etc/ssl/a.pem".into(),
            subject: "CN=a".into(),
            issuer: "CN=root".into(),
            serial_hex: "0A:FF".into(),
            public_key_oid: "1.2.840.10045.2.1".into(),
            public_key: "EC P-384".into(),
            signature_algorithm: "ecdsa-with-SHA384".into(),
            is_ca: true,
            risk: RiskAssessment::rated(Verdict::Interim, RiskCategory::ClassicalInterim, 0, "an ECDSA P-384 key."),
        };
        let bom = build(&[one_output(vec![], vec![cert])]);
        let c = &bom["components"][0];
        assert_eq!((c["type"].as_str(), c["name"].as_str()), (Some("cryptographic-asset"), Some("CN=a")));
        assert_eq!(c["bom-ref"], "crypto/cert/0a-ff-1");
        assert_eq!(c["description"], "INTERIM: an ECDSA P-384 key.");
        assert_eq!(c["evidence"]["occurrences"][0]["additionalContext"], "issuer=CN=root");
        let cp = &c["cryptoProperties"];
        assert_eq!((cp["assetType"].as_str(), cp["oid"].as_str()), (Some("certificate"), Some("1.2.840.10045.2.1")));
        assert_eq!(cp["certificateProperties"]["issuerName"], "CN=root");
        assert_eq!(cp["certificateProperties"]["certificateFormat"], "X.509");
        let p = props(c);
        assert_eq!((p["pqchunter:is_ca"].as_str(), p["pqchunter:verdict"].as_str()), ("true", "interim"));
        assert_eq!(p["pqchunter:public_key_oid"], "1.2.840.10045.2.1");
        assert_eq!(bom["dependencies"][0]["dependsOn"][0], "crypto/cert/0a-ff-1");
    }
}
