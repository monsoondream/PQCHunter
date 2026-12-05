//! The k8s collector on a fuzzed `kube-apiserver.yaml`.
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_k8s::KubernetesCollector, "kube-apiserver.yaml", data);
    });
}
