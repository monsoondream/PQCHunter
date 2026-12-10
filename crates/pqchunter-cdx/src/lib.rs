//! CycloneDX 1.6 CBOM writer, and reader for network-service CBOMs (1.6, 1.7).

#![forbid(unsafe_code)]

pub mod read;

use pqchunter_core::{
    redact_text, redact_value, CertRecord, CollectorOutput, ConfigObservation, CryptoFinding,
    ReferencedArtifact, RiskAssessment, RiskCategory, ScanError, Verdict,
};
use serde::Serialize;
use serde_json::ser::{Formatter, PrettyFormatter, Serializer};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;

/// Text of the report: borrowed from the scan results where it is written as it is, so a large
/// report does not hold a second copy of every string.
type Text<'a> = Cow<'a, str>;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDx16Bom<'a> {
    pub bom_format: &'static str,
    pub spec_version: &'static str,
    pub serial_number: &'a str,
    pub version: u32,
    pub metadata: CdxMetadata<'a>,
    pub components: Vec<CdxComponent<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<CdxDependency>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxMetadata<'a> {
    pub timestamp: &'a str,
    pub tools: CdxTools<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<CdxComponent<'a>>,
}

#[derive(Debug, Serialize)]
pub struct CdxTools<'a> {
    pub components: Vec<CdxComponent<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxComponent<'a> {
    #[serde(rename = "type")]
    pub component_type: &'static str,
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    pub name: Text<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<Text<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<Vec<CdxProperty<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CdxEvidence<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto_properties: Option<CdxCryptoProperties<'a>>,
}

#[derive(Debug, Serialize)]
pub struct CdxProperty<'a> {
    pub name: Text<'a>,
    pub value: Text<'a>,
}

#[derive(Debug, Serialize)]
pub struct CdxEvidence<'a> {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub occurrences: Vec<CdxOccurrence<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxOccurrence<'a> {
    pub location: Text<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_context: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxCryptoProperties<'a> {
    pub asset_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_properties: Option<CdxAlgorithmProperties<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_properties: Option<CdxCertificateProperties<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<&'a str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxAlgorithmProperties<'a> {
    pub primitive: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_set_identifier: Option<&'a str>,
    // External CycloneDX 1.6 schema key; the name is fixed by the standard.
    #[serde(rename = "nistQuantumSecurityLevel", skip_serializing_if = "Option::is_none")]
    pub quantum_security_level: Option<u8>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxCertificateProperties<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_name: Option<Text<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_name: Option<Text<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_format: Option<&'static str>,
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
fn safe(text: &str) -> Text<'_> {
    redact_text(text)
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

fn property<'a>(name: &'static str, value: impl Into<Text<'a>>) -> CdxProperty<'a> {
    CdxProperty { name: Cow::Borrowed(name), value: value.into() }
}

/// CBOM value of a verdict: `pass`, `interim`, `fail`, `info`, `not-rated`.
fn verdict_slug(v: Verdict) -> String {
    v.label().to_ascii_lowercase().replace(' ', "-")
}

/// The finding message: always starts with the verdict label, never contains a secret.
fn message(risk: &RiskAssessment) -> Text<'_> {
    let text = redact_text(&risk.rationale);
    let label = risk.verdict.label();
    if text.starts_with(label) {
        text
    } else {
        Cow::Owned(format!("{label}: {text}"))
    }
}

/// Risk properties. `Info` and `NotRated` items are not rated, so they carry the verdict only:
/// no category, level or compliance claim.
fn risk_properties(risk: &RiskAssessment) -> Vec<CdxProperty<'_>> {
    let mut props = vec![property("pqchunter:verdict", verdict_slug(risk.verdict))];
    if risk.verdict.is_rated() {
        props.push(property("pqchunter:risk_category", category_slug(risk.category)));
        props.push(property("pqchunter:quantum_security_level", risk.quantum_security_level.to_string()));
        props.push(property("pqchunter:policy_compliant", risk.policy_compliant.to_string()));
    }
    if let Some(best) = risk.best_offered {
        props.push(property("pqchunter:best_offered", verdict_slug(best)));
    }
    for (i, line) in risk.advisory.iter().enumerate() {
        props.push(CdxProperty { name: Cow::Owned(format!("pqchunter:advisory_{i}")), value: Cow::Borrowed(line) });
    }
    if let Some(fix) = &risk.fix {
        props.push(property("pqchunter:fix_target", fix.target.as_str()));
        props.extend(fix.interim.as_deref().map(|interim| property("pqchunter:fix_interim", interim)));
    }
    props.extend(risk.facts.iter().map(|(name, value)| CdxProperty {
        name: Cow::Owned(format!("pqchunter:{name}")),
        value: Cow::Borrowed(value),
    }));
    props
}

/// The one occurrence of an item: where it was found.
fn evidence(location: Text<'_>, line: Option<u64>, offset: Option<u64>, context: Option<String>) -> Option<CdxEvidence<'_>> {
    Some(CdxEvidence { occurrences: vec![CdxOccurrence { location, line, offset, additional_context: context }] })
}

fn map_crypto_finding(idx: usize, f: &CryptoFinding) -> CdxComponent<'_> {
    let bom_ref = format!("crypto/algo/{}-{}", sanitize_ref(&f.algorithm_name), idx);
    let mut props = risk_properties(&f.risk);
    props.push(property("pqchunter:finding_id", f.id.as_str()));

    CdxComponent {
        component_type: "cryptographic-asset",
        bom_ref: Some(bom_ref),
        name: safe(&f.algorithm_name),
        version: None,
        description: Some(message(&f.risk)),
        properties: Some(props),
        evidence: evidence(safe(&f.location), f.line, f.offset, None),
        crypto_properties: Some(CdxCryptoProperties {
            asset_type: "algorithm",
            oid: f.oid.as_deref(),
            algorithm_properties: Some(CdxAlgorithmProperties {
                primitive: &f.primitive,
                parameter_set_identifier: f.parameter_set.as_deref(),
                quantum_security_level: f.risk.verdict.is_rated().then_some(f.risk.quantum_security_level),
            }),
            certificate_properties: None,
        }),
    }
}

fn map_config_observation(idx: usize, obs: &ConfigObservation) -> CdxComponent<'_> {
    let bom_ref = format!("config/obs/{}-{}", sanitize_ref(&obs.directive), idx);
    let value = redact_value(&obs.directive, &obs.value);
    let (file, directive) = (safe(&obs.source_file), safe(&obs.directive));
    let name = format!("{file} ({directive})");
    let context = format!("{directive} = {value}");
    let mut props = risk_properties(&obs.risk);
    props.push(property("pqchunter:directive", directive));
    props.push(property("pqchunter:value", value));

    CdxComponent {
        component_type: "file",
        bom_ref: Some(bom_ref),
        name: Cow::Owned(name),
        version: None,
        description: Some(message(&obs.risk)),
        properties: Some(props),
        evidence: evidence(file, obs.line, None, Some(context)),
        crypto_properties: None,
    }
}

fn map_cert_record(idx: usize, cert: &CertRecord) -> CdxComponent<'_> {
    let bom_ref = format!("crypto/cert/{}-{}", sanitize_ref(&cert.serial_hex), idx);
    let mut props = risk_properties(&cert.risk);
    props.push(property("pqchunter:is_ca", cert.is_ca.to_string()));
    props.push(property("pqchunter:public_key_oid", cert.public_key_oid.as_str()));

    CdxComponent {
        component_type: "cryptographic-asset",
        bom_ref: Some(bom_ref),
        name: safe(&cert.subject),
        version: None,
        description: Some(message(&cert.risk)),
        properties: Some(props),
        evidence: evidence(safe(&cert.source_file), None, None, Some(format!("issuer={}", safe(&cert.issuer)))),
        crypto_properties: Some(CdxCryptoProperties {
            asset_type: "certificate",
            oid: Some(&cert.public_key_oid),
            algorithm_properties: None,
            certificate_properties: Some(CdxCertificateProperties {
                subject_name: Some(safe(&cert.subject)),
                issuer_name: Some(safe(&cert.issuer)),
                certificate_format: Some("X.509"),
            }),
        }),
    }
}

fn map_referenced_artifact(idx: usize, art: &ReferencedArtifact) -> CdxComponent<'_> {
    let bom_ref = format!("artifact/ref/{}-{}", sanitize_ref(&art.role), idx);
    CdxComponent {
        component_type: "file",
        bom_ref: Some(bom_ref),
        name: safe(&art.path),
        version: None,
        description: Some(Cow::Owned(format!(
            "Referenced artifact (role={}, exists_on_disk={})",
            art.role, art.exists_on_disk
        ))),
        properties: Some(vec![
            property("pqchunter:role", art.role.as_str()),
            property("pqchunter:exists_on_disk", art.exists_on_disk.to_string()),
        ]),
        evidence: evidence(safe(&art.path), None, None, None),
        crypto_properties: None,
    }
}

fn next_id(seq: &mut usize) -> usize {
    *seq += 1;
    *seq
}

/// Pretty JSON that also writes as `\uXXXX` the characters a terminal or editor can act on but
/// serde writes as they are: the C1 controls (U+0080 to U+009F), the line and paragraph
/// separators (U+2028, U+2029) and the 12 Bidi_Control marks. A report opened in a terminal or
/// an editor then shows no hidden line break and no text turned around.
struct Escaping<'i>(PrettyFormatter<'i>);

/// True for a character that is written as `\uXXXX`.
fn hidden(c: char) -> bool {
    matches!(c, '\u{80}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{61c}' | '\u{200e}' | '\u{200f}')
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

impl Formatter for Escaping<'_> {
    fn write_string_fragment<W: ?Sized + io::Write>(&mut self, w: &mut W, fragment: &str) -> io::Result<()> {
        let mut rest = fragment;
        while let Some((at, c)) = rest.char_indices().find(|(_, c)| hidden(*c)) {
            w.write_all(&rest.as_bytes()[..at])?;
            write!(w, "\\u{:04x}", u32::from(c))?;
            rest = &rest[at + c.len_utf8()..];
        }
        w.write_all(rest.as_bytes())
    }

    // The layout is the pretty formatter's.
    fn begin_array<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.begin_array(w)
    }
    fn end_array<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.end_array(w)
    }
    fn begin_array_value<W: ?Sized + io::Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        self.0.begin_array_value(w, first)
    }
    fn end_array_value<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.end_array_value(w)
    }
    fn begin_object<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.begin_object(w)
    }
    fn end_object<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.end_object(w)
    }
    fn begin_object_key<W: ?Sized + io::Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        self.0.begin_object_key(w, first)
    }
    fn begin_object_value<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.begin_object_value(w)
    }
    fn end_object_value<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.0.end_object_value(w)
    }
}

/// Writes `value` as pretty JSON with the hidden characters escaped.
fn write_escaped<W: io::Write, T: Serialize>(w: W, value: &T) -> Result<(), serde_json::Error> {
    value.serialize(&mut Serializer::with_formatter(w, Escaping(PrettyFormatter::new())))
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
    let mut out = Vec::new();
    write_cyclonedx_1_6(&mut out, target_name, outputs, serial_number, timestamp_iso8601, tool_version, system)?;
    // Always UTF-8: serde writes the text it is given, and every escape is ASCII.
    String::from_utf8(out).map_err(serde::ser::Error::custom)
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
    write_escaped(w, &build_bom(target_name, outputs, serial_number, timestamp_iso8601, tool_version, system))
}

/// One output's components and the scope component that names them, added to `components`;
/// gives the scope's dependency entry.
fn add_output<'a>(
    out_idx: usize,
    out: &'a CollectorOutput,
    seq: &mut usize,
    components: &mut Vec<CdxComponent<'a>>,
) -> (String, (Vec<String>, Vec<String>)) {
    let col_ref = format!("collector/{}-{}", sanitize_ref(&out.collector_id), out_idx);
    let start = components.len();
    components.extend(out.crypto_findings.iter().map(|f| map_crypto_finding(next_id(seq), f)));
    let provides: Vec<String> = components[start..].iter().filter_map(|c| c.bom_ref.clone()).collect();
    let start = components.len();
    components.extend(out.config_observations.iter().map(|o| map_config_observation(next_id(seq), o)));
    components.extend(out.certificates.iter().map(|c| map_cert_record(next_id(seq), c)));
    components.extend(out.referenced_artifacts.iter().map(|a| map_referenced_artifact(next_id(seq), a)));
    let depends_on: Vec<String> = components[start..].iter().filter_map(|c| c.bom_ref.clone()).collect();
    components.push(scope(out, col_ref.clone()));
    (col_ref, (provides, depends_on))
}

/// The component that stands for one collector output, with its error count and errors.
fn scope(out: &CollectorOutput, col_ref: String) -> CdxComponent<'_> {
    let mut col_props = vec![property("pqchunter:error_count", out.errors.len().to_string())];
    for (e_idx, ScanError { path, message }) in out.errors.iter().enumerate() {
        col_props.push(CdxProperty {
            name: Cow::Owned(format!("pqchunter:error_{e_idx}")),
            value: Cow::Owned(redact_text(&format!("{path}: {message}")).into_owned()),
        });
    }
    CdxComponent {
        component_type: "application",
        bom_ref: Some(col_ref),
        name: Cow::Borrowed(&out.collector_id),
        version: None,
        description: Some(Cow::Borrowed("pqchunter collector output scope")),
        properties: Some(col_props),
        evidence: None,
        crypto_properties: None,
    }
}

/// A component with only a type, a name and maybe a version and properties.
fn plain_component<'a>(component_type: &'static str, name: &'a str, version: Option<&'a str>, properties: Option<Vec<CdxProperty<'a>>>) -> CdxComponent<'a> {
    CdxComponent {
        component_type,
        bom_ref: None,
        name: Cow::Borrowed(name),
        version,
        description: None,
        properties,
        evidence: None,
        crypto_properties: None,
    }
}

fn build_bom<'a>(
    target_name: &'a str,
    outputs: &'a [CollectorOutput],
    serial_number: &'a str,
    timestamp_iso8601: &'a str,
    tool_version: &'a str,
    system: &'a [(String, String)],
) -> CycloneDx16Bom<'a> {
    let mut components: Vec<CdxComponent<'a>> = Vec::new();
    // One counter for the whole report, so every bom-ref is unique.
    let mut seq = 0usize;
    // Filled one entry at a time: collecting into the map would sort a list first, which adds a
    // sort to the binary for no gain.
    let mut deps: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for (i, out) in outputs.iter().enumerate() {
        let (col_ref, lists) = add_output(i, out, &mut seq, &mut components);
        deps.insert(col_ref, lists);
    }
    let dependencies: Vec<CdxDependency> = deps
        .into_iter()
        .map(|(bom_ref, (provides, depends_on))| CdxDependency { bom_ref, provides, depends_on })
        .collect();
    // The per-program summary: what was found on the scanned system and its result.
    let summary = (!system.is_empty())
        .then(|| system.iter().map(|(name, value)| CdxProperty { name: Cow::Borrowed(name), value: Cow::Borrowed(value) }).collect());

    CycloneDx16Bom {
        bom_format: "CycloneDX",
        spec_version: "1.6",
        serial_number,
        version: 1,
        metadata: CdxMetadata {
            timestamp: timestamp_iso8601,
            tools: CdxTools { components: vec![plain_component("application", "pqchunter", Some(tool_version), None)] },
            component: Some(plain_component("device", target_name, None, summary)),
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
            alone: false,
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
            let risk = RiskAssessment::rated(Verdict::Pass, cat, 5, "x");
            let p = risk_properties(&risk);
            let got = p.iter().find(|p| p.name == "pqchunter:risk_category").map(|p| &*p.value);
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

    /// Characters a terminal or editor can act on, that serde would write as they are.
    const HIDDEN: [char; 17] = [
        '\u{80}', '\u{85}', '\u{9b}', '\u{9f}', '\u{2028}', '\u{2029}', '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}',
        '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2069}',
    ];

    #[test]
    fn line_breaks_c1_controls_and_bidi_marks_are_written_as_escapes() {
        let text: String = HIDDEN.iter().flat_map(|c| [*c, 'x']).collect();
        let mut out = sample_output("esc");
        out.config_observations[2].directive = text.clone();
        out.config_observations[2].value = text.clone();
        let mut written = Vec::new();
        write_cyclonedx_1_6(&mut written, &text, &[out.clone()], "urn:uuid:0", "t", "0", &[]).unwrap();
        let as_string = collector_outputs_to_cyclonedx_1_6(&text, &[out], "urn:uuid:0", "t", "0", &[]).unwrap();
        for json in [String::from_utf8(written).unwrap(), as_string] {
            assert!(json.chars().all(|c| !HIDDEN.contains(&c) && c != '\u{2068}'), "a hidden character is written as it is");
            assert!(json.contains("\\u202e") && json.contains("\\u0085") && json.contains("\\u2028"), "{json}");
            let v: serde_json::Value = serde_json::from_str(&json).expect("still valid JSON");
            assert_eq!(v["metadata"]["component"]["name"], text.as_str(), "the escapes read back as the same text");
            assert!(json.contains("\n  \"bomFormat\": \"CycloneDX\""), "still pretty JSON");
        }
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
