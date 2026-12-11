//! Speed of the parts that grow with input size: list rating, secret masking, each parser,
//! the CycloneDX writer and reader, and a whole scan of the test fixtures (every collector, like `all`).
//! Inputs are generated in a temp folder so the numbers do not depend on the host.

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use pqchunter_core::{
    classify_key_exchange_groups, classify_seen, classify_tls12_ciphers, redact_text, Collector, CollectorOutput,
    ConfigObservation, ListDialect, RiskAssessment, ScanContext, IANA_TLS12_SUITES,
};
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn temp(name: &str, data: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqchunter-bench-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    fs::write(&p, data).unwrap();
    p
}

fn scan(col: &dyn Collector, path: &Path) -> CollectorOutput {
    col.collect_from_path(&ScanContext::default(), &path.to_string_lossy())
}

fn policy(c: &mut Criterion) {
    let mut g = c.benchmark_group("policy");
    g.bench_function("kex_short", |b| b.iter(|| classify_key_exchange_groups(black_box("SecP384r1MLKEM1024:MLKEM1024"), ListDialect::OpenSslGroups)));
    let long = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:x25519:secp256r1:secp384r1:secp521r1:ffdhe2048:ffdhe3072:MLKEM1024";
    g.bench_function("kex_long", |b| b.iter(|| classify_key_exchange_groups(black_box(long), ListDialect::OpenSslGroups)));
    let ssh = "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384,diffie-hellman-group16-sha512";
    g.bench_function("kex_ssh", |b| b.iter(|| classify_key_exchange_groups(black_box(ssh), ListDialect::OpenSsh)));
    let ciphers = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:!aNULL:!MD5";
    g.bench_function("tls12_ciphers", |b| b.iter(|| classify_tls12_ciphers(black_box(ciphers))));
    g.finish();
}

fn redact(c: &mut Criterion) {
    let text = "ssl_ciphers HIGH; password=Sup3r; url=https://u:p@h/x; ".repeat(1200);
    let mut g = c.benchmark_group("redact");
    g.throughput(Throughput::Bytes(text.len() as u64));
    g.bench_function("text_64k", |b| b.iter(|| redact_text(black_box(&text)).len()));
    g.finish();
}

fn certs(c: &mut Criterion) {
    let dir = root().join("tests/fixtures/certs");
    let mut bundle = Vec::new();
    for _ in 0..50 {
        for e in fs::read_dir(&dir).unwrap() {
            bundle.extend(fs::read(e.unwrap().path()).unwrap());
        }
    }
    let path = temp("bundle.pem", &bundle);
    assert_eq!(scan(&pqchunter_certs::CertsCollector, &path).certificates.len(), 300);
    let mut g = c.benchmark_group("certs");
    g.throughput(Throughput::Elements(300));
    g.bench_function("bundle_300", |b| b.iter(|| scan(&pqchunter_certs::CertsCollector, &path).certificates.len()));
    g.finish();
}

fn nginx(c: &mut Criterion) {
    let servers: String = (0..500)
        .map(|i| format!("server {{ listen {i}; ssl_protocols TLSv1.3; ssl_ecdh_curve MLKEM1024; ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; }}\n"))
        .collect();
    let path = temp("nginx.conf", format!("events {{}}\nhttp {{\n{servers}}}\n").as_bytes());
    assert!(scan(&pqchunter_nginx::NginxCollector, &path).config_observations.len() >= 500);
    let mut g = c.benchmark_group("nginx");
    g.throughput(Throughput::Elements(500));
    g.bench_function("servers_500", |b| b.iter(|| scan(&pqchunter_nginx::NginxCollector, &path).config_observations.len()));
    g.finish();
}

fn postgres(c: &mut Criterion) {
    let mut text = String::new();
    for i in 0..2000 {
        text.push_str(&format!("# comment {i}\nwork_mem = '{i}MB'\n"));
    }
    text.push_str("ssl = on\nssl_min_protocol_version = 'TLSv1.3'\nssl_groups = 'MLKEM1024'\n");
    let path = temp("postgresql.conf", text.as_bytes());
    assert!(!scan(&pqchunter_postgres::PostgresCollector, &path).config_observations.is_empty());
    c.bench_function("postgres/lines_6000", |b| b.iter(|| scan(&pqchunter_postgres::PostgresCollector, &path).config_observations.len()));
}

fn sshd(c: &mut Criterion) {
    let path = root().join("tests/fixtures/sshd/sshd_config");
    assert!(!scan(&pqchunter_configs::ConfigsCollector, &path).config_observations.is_empty());
    c.bench_function("configs/sshd_config", |b| b.iter(|| scan(&pqchunter_configs::ConfigsCollector, &path).config_observations.len()));
}

fn rulepack(c: &mut Criterion) {
    // sshd_config is read by the built-in OpenSSH reader, not by a rule pack, so the rule pack
    // evaluator is timed on an Apache file that a shipped pack reads.
    let packs = pqchunter_rulepack::RulePackEvaluator::from_directory(&root().join("crates/pqchunter-rulepack/rules/vendors")).unwrap();
    let text = "SSLProtocol -all +TLSv1.3\nSSLCipherSuite ECDHE-RSA-AES256-GCM-SHA384\n".repeat(250);
    let mut once = CollectorOutput::default();
    packs.evaluate_text("/etc/apache2/apache2.conf", &text, &mut once);
    assert!(!once.config_observations.is_empty());
    c.bench_function("rulepack/apache_500", |b| {
        b.iter(|| {
            let mut out = CollectorOutput::default();
            packs.evaluate_text("/etc/apache2/apache2.conf", black_box(&text), &mut out);
            out.config_observations.len()
        })
    });
}

fn binscan(c: &mut Criterion) {
    // A real program (this benchmark's own executable), so the whole scan path is timed,
    // not the quick "not a program" exit.
    let exe = std::env::current_exe().expect("own path");
    let path = exe.clone();
    let first = scan(&pqchunter_binscan::BinaryCollector, &path);
    assert!(first.errors.is_empty(), "the benchmark must scan a real program: {:?}", first.errors);
    let size = std::fs::metadata(&exe).expect("size").len();
    let mut g = c.benchmark_group("binscan");
    g.throughput(Throughput::Bytes(size));
    g.sample_size(20);
    g.bench_function("own_executable", |b| b.iter(|| scan(&pqchunter_binscan::BinaryCollector, &path).crypto_findings.len()));
    g.finish();
}

fn cdx(c: &mut Criterion) {
    let out = CollectorOutput {
        config_observations: (0..10_000)
            .map(|i| ConfigObservation {
                source_file: format!("/etc/f{i}.conf"),
                line: Some(i),
                directive: "ssl_ecdh_curve".into(),
                value: "X25519".into(),
                risk: classify_key_exchange_groups("X25519", ListDialect::OpenSslGroups),
            })
            .collect(),
        ..Default::default()
    };
    let mut g = c.benchmark_group("cdx");
    g.throughput(Throughput::Elements(10_000));
    g.sample_size(20);
    g.bench_function("report_10k", |b| {
        b.iter(|| pqchunter_cdx::collector_outputs_to_cyclonedx_1_6("b", std::slice::from_ref(&out), "urn:uuid:0", "t", "1", &[]).unwrap().len())
    });
    g.finish();
    let _ = RiskAssessment::info("x");
}

/// Largest CBOM read (the reader's file cap) and the reader's entry budget.
const CBOM_BYTES: usize = pqchunter_core::walk::MAX_FILE_BYTES as usize;
const CBOM_ENTRIES: usize = pqchunter_cdx::read::MAX_ENTRIES;
const SUITES: [&str; 4] = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"];
const GROUPS: [&str; 4] = ["X25519MLKEM768", "secp384r1", "x25519", "secp256r1"];
/// Suites per TLS item and groups per suite, chosen so that the file reaches both the byte cap
/// and the entry budget at about the same time.
const SUITES_PER_ITEM: usize = 6;
const GROUPS_PER_SUITE: usize = 17;

/// The TLS 1.2 suites nmap 7.94 saw a test server accept.
const PORT_8444: [&str; 25] = [
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_256_CCM",
    "TLS_RSA_WITH_ARIA_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CCM",
    "TLS_RSA_WITH_ARIA_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA256", "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
    "TLS_RSA_WITH_AES_128_CBC_SHA256", "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
];

/// The three parts of a CBOM being built: services, components and dependencies.
#[derive(Default)]
struct CbomParts {
    services: String,
    components: String,
    dependencies: String,
}

/// List entries one generated service adds: the service, 2 endpoints, 2 items, their suites
/// and groups, its dependency and 2 dependsOn entries.
const fn entries_per_service() -> usize {
    8 + 2 * SUITES_PER_ITEM * (1 + GROUPS_PER_SUITE)
}

/// Adds one TLS service with a TLS 1.2 and a TLS 1.3 item.
fn add_tls_service(parts: &mut CbomParts, i: usize) {
    let sep = if i == 0 { "" } else { "," };
    let _ = write!(parts.services, r#"{sep}{{"bom-ref":"svc-{i}","name":"https","version":"nginx 1.28.3","endpoints":["tls://192.0.2.{}:443","tls://host-{i}.example.test:443"]}}"#, i % 250);
    let _ = write!(parts.dependencies, r#"{sep}{{"ref":"svc-{i}","dependsOn":["svc-{i}-tls-1.2","svc-{i}-tls-1.3"]}}"#);
    for (n, version) in ["1.2", "1.3"].iter().enumerate() {
        let comma = if i == 0 && n == 0 { "" } else { "," };
        let _ = write!(parts.components, r#"{comma}{{"type":"cryptographic-asset","bom-ref":"svc-{i}-tls-{version}","cryptoProperties":{{"assetType":"protocol","protocolProperties":{{"type":"tls","version":"{version}","cipherSuites":["#);
        for s in 0..SUITES_PER_ITEM {
            let comma = if s == 0 { "" } else { "," };
            let _ = write!(parts.components, r#"{comma}{{"name":"{}","tlsGroups":["#, SUITES[s % SUITES.len()]);
            for g in 0..GROUPS_PER_SUITE {
                let comma = if g == 0 { "" } else { "," };
                let _ = write!(parts.components, r#"{comma}"{}""#, GROUPS[(g + s) % GROUPS.len()]);
            }
            parts.components.push_str("]}");
        }
        parts.components.push_str("]}}}");
    }
}

fn parts_len(parts: &CbomParts) -> usize {
    parts.services.len() + parts.components.len() + parts.dependencies.len()
}

/// A CBOM of TLS services as large as the reader takes: up to 16 MiB and up to the entry
/// budget, whichever comes first. Built here, never stored in the repository.
fn big_cbom() -> String {
    const HEAD: &str = r#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"services":["#;
    // Room for the head, the tail and one more service than the last one added.
    const ROOM: usize = 1024;
    let mut parts = CbomParts::default();
    let (mut i, mut last) = (0, 0);
    let room_left = |parts: &CbomParts, last: usize| parts_len(parts) + last + ROOM <= CBOM_BYTES;
    while i < pqchunter_cdx::read::MAX_SERVICES && (i + 1) * entries_per_service() <= CBOM_ENTRIES && room_left(&parts, last) {
        let before = parts_len(&parts);
        add_tls_service(&mut parts, i);
        last = parts_len(&parts) - before;
        i += 1;
    }
    let text = format!(r#"{HEAD}{}],"components":[{}],"dependencies":[{}]}}"#, parts.services, parts.components, parts.dependencies);
    assert!(text.len() <= CBOM_BYTES, "{} bytes", text.len());
    text
}

/// The CBOM reader: parse and link of the three contract examples and of a 16 MiB CBOM at the
/// entry budget, and rating the 25 TLS 1.2 names a scan saw.
fn cbom(c: &mut Criterion) {
    let data = root().join("crates/pqchunter-cdx/tests/data");
    let mut g = c.benchmark_group("cbom");
    for name in ["ssh", "tls", "cert"] {
        let bytes = fs::read(data.join(format!("{name}.cbom.json"))).unwrap();
        g.bench_function(format!("read_{name}"), |b| b.iter(|| read_and_link(black_box(&bytes))));
    }
    g.bench_function("classify_seen_25", |b| {
        b.iter(|| classify_seen(black_box(&PORT_8444), ListDialect::Plain, &IANA_TLS12_SUITES).verdict)
    });
    let big = big_cbom();
    g.throughput(Throughput::Bytes(big.len() as u64));
    g.sample_size(10);
    g.bench_function("read_16mib", |b| b.iter(|| read_and_link(black_box(big.as_bytes()))));
    g.finish();
}

/// Services linked, so the work cannot be optimised away.
fn read_and_link(bytes: &[u8]) -> usize {
    let bom = pqchunter_cdx::read::parse(bytes).unwrap();
    pqchunter_cdx::read::link(&bom).services.len()
}

/// Every collector on the whole fixtures folder, as `pqchunter-cli all --path tests/fixtures` does.
fn whole_scan(c: &mut Criterion) {
    let dir = root().join("tests/fixtures");
    let cols: Vec<Box<dyn Collector>> = vec![
        Box::new(pqchunter_certs::CertsCollector),
        Box::new(pqchunter_nginx::NginxCollector),
        Box::new(pqchunter_postgres::PostgresCollector),
        Box::new(pqchunter_configs::ConfigsCollector),
        Box::new(pqchunter_binscan::BinaryCollector),
    ];
    c.bench_function("e2e/fixtures_all_collectors", |b| {
        b.iter_batched(|| (), |_| cols.iter().map(|col| scan(col.as_ref(), &dir).config_observations.len()).sum::<usize>(), BatchSize::SmallInput)
    });
}

criterion_group!(benches, policy, redact, certs, nginx, postgres, sshd, rulepack, binscan, cdx, cbom, whole_scan);
criterion_main!(benches);
