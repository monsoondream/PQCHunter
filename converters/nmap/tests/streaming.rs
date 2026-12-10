//! Streaming: each host's items reach the writer while the reader is still in the file, and the
//! memory kept for the end (services and links) stays small per service, however many hosts.
//!
//! A counting allocator measures the heap. The tests in this file share it, so they take one lock
//! and run one at a time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{self, BufRead, Read, Write};
use std::rc::Rc;
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicUsize, Ordering};

use nmap_to_cbom::{LIMITS, convert, shipped_facts};

/// Counts the bytes in use and the highest count seen since the last reset.
struct Counting;

static IN_USE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes straight to the system allocator; only two counters are added.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps the `GlobalAlloc::alloc` contract, passed on unchanged.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = IN_USE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller keeps the `GlobalAlloc::dealloc` contract, passed on unchanged.
        unsafe { System.dealloc(ptr, layout) };
        IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// One test at a time, so the counters see only one conversion.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const HOSTS: usize = 10_000;

/// A scan of `HOSTS` hosts, each with one SSH port whose lists are about 3 KB, so keeping the
/// items until the end would cost about 30 MB. Built once for both tests.
fn big_scan() -> &'static [u8] {
    static XML: OnceLock<Vec<u8>> = OnceLock::new();
    XML.get_or_init(build_scan)
}

fn build_scan() -> Vec<u8> {
    let names: String = (0..60).map(|i| format!("<elem>kex-algorithm-number-{i:03}@vendor.example.test</elem>\n")).collect();
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner=\"nmap\" version=\"7.94SVN\">\n");
    for i in 0..HOSTS {
        let addr = format!("192.0.2.{}", i % 250 + 1);
        xml.push_str(&format!(
            "<host><status state=\"up\" reason=\"syn-ack\" reason_ttl=\"0\"/>\n<address addr=\"{addr}\" addrtype=\"ipv4\"/>\n<hostnames>\n</hostnames>\n<ports><port protocol=\"tcp\" portid=\"{}\"><state state=\"open\" reason=\"syn-ack\" reason_ttl=\"0\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"9.9p1\" extrainfo=\"protocol 2.0\" method=\"probed\" conf=\"10\"/><script id=\"ssh2-enum-algos\" output=\"...\">\n<table key=\"kex_algorithms\">\n{names}</table>\n</script></port>\n</ports>\n</host>\n",
            22 + i / 250
        ));
    }
    xml.push_str(&format!("<runstats><finished exit=\"success\"/><hosts up=\"{HOSTS}\" down=\"0\" total=\"{HOSTS}\"/></runstats>\n</nmaprun>\n"));
    xml.into_bytes()
}

/// A reader over bytes that tells how far it has been read.
struct Tracked<'a> {
    data: &'a [u8],
    at: usize,
    read: Rc<Cell<usize>>,
}

impl Read for Tracked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.len().min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for Tracked<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        // At most 64 KiB at a time, as the program's own reader gives.
        let end = (self.at + 64 * 1024).min(self.data.len());
        Ok(&self.data[self.at..end])
    }

    fn consume(&mut self, n: usize) {
        self.at += n;
        self.read.set(self.at);
    }
}

/// A writer that keeps nothing: it notes how far the reader was when the first component arrived.
struct Watch {
    read: Rc<Cell<usize>>,
    tail: Vec<u8>,
    first_component_at: Option<usize>,
    written: u64,
}

impl Write for Watch {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.first_component_at.is_none() {
            // Keep only a short tail, so a marker cut between two writes is still found.
            self.tail.extend_from_slice(buf);
            if self.tail.windows(9).any(|w| w == b"svc-1-ssh") {
                self.first_component_at = Some(self.read.get());
            }
            let keep = self.tail.len().saturating_sub(16);
            self.tail.drain(..keep);
        }
        self.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_first_host_is_written_long_before_the_reader_reaches_the_end() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let xml = big_scan();
    let read = Rc::new(Cell::new(0));
    let input = Tracked { data: xml, at: 0, read: Rc::clone(&read) };
    let mut out = Watch { read: Rc::clone(&read), tail: Vec::new(), first_component_at: None, written: 0 };
    let s = convert(input, &mut out, &shipped_facts(), "test", &LIMITS).expect("the scan converts");
    assert_eq!(s.services, HOSTS);
    let at = out.first_component_at.expect("svc-1-ssh was written");
    assert!(at < xml.len() / 100, "the first host's item was written after {at} of {} input bytes", xml.len());
    assert!(out.written > (HOSTS * 3000) as u64, "every host's lists were written: {} bytes", out.written);
}

#[test]
fn memory_stays_under_512_bytes_per_service() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // Built before the count starts, so the input itself is not counted.
    let xml = big_scan();
    let facts = shipped_facts();
    let mut sink = io::sink();
    let base = IN_USE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let s = convert(xml, &mut sink, &facts, "test", &LIMITS).expect("the scan converts");
    let grew = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    assert_eq!(s.services, HOSTS);
    let budget = HOSTS * 512 + (1 << 20);
    assert!(grew < budget, "the heap grew by {grew} bytes for {HOSTS} services; budget {budget} (512 bytes per service and 1 MiB for buffers)");
}
