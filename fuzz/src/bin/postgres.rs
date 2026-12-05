//! The postgres collector on a fuzzed `postgresql.conf`.
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_postgres::PostgresCollector, "postgresql.conf", data);
    });
}
