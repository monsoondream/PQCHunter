//! Speed of the parts that grow with input size: list rating, secret masking, each parser,
//! the CycloneDX writer, and a whole scan of the test fixtures (every collector, like `all`).
//! Inputs are generated in a temp folder so the numbers do not depend on the host.

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use pqchunter_core::{
    classify_key_exchange_groups, classify_tls12_ciphers, redact_text, Collector, CollectorOutput, ConfigObservation,
    ListDialect, RiskAssessment, ScanContext,
};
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
    let packs = pqchunter_rulepack::RulePackEvaluator::from_directory(&root().join("crates/pqchunter-rulepack/rules/vendors")).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    let mut once = CollectorOutput::default();
    packs.evaluate_text("/etc/ssh/sshd_config", &text, &mut once);
    assert!(!once.config_observations.is_empty());
    c.bench_function("rulepack/sshd_config", |b| {
        b.iter(|| {
            let mut out = CollectorOutput::default();
            packs.evaluate_text("/etc/ssh/sshd_config", black_box(&text), &mut out);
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

criterion_group!(benches, policy, redact, certs, nginx, postgres, sshd, binscan, cdx, whole_scan);
criterion_main!(benches);
