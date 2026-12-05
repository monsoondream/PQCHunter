//! Telling a file's program from its content: every reader's grammar check on fuzzed text, then
//! the reader that accepts it reads the file under a name that tells nothing ("input").
use pqchunter_core::walk::Head;
use pqchunter_core::Collector;
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        let readers: [&dyn Collector; 5] = [
            &pqchunter_nginx::NginxCollector,
            &pqchunter_postgres::PostgresCollector,
            &pqchunter_configs::ConfigsCollector,
            &pqchunter_docker::DockerCollector,
            &pqchunter_k8s::KubernetesCollector,
        ];
        // The first byte says whether the text was cut short at the read limit.
        let Some((&flag, body)) = data.split_first() else { return };
        let head = Head { bytes: body.to_vec(), cut: flag & 1 == 1 };
        let _ = pqchunter_certs::is_certificate(&head);
        if head.is_binary() {
            return;
        }
        let text = head.text();
        for r in readers {
            if r.identify(&text, head.cut).is_yes() && !head.cut {
                collect(r, "input", body);
            }
        }
    });
}
