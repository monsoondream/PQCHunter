//! The child side of the live check. It loads the system's own libssl, lets OpenSSL read its
//! configuration as any program would, and writes what a new client and a new server TLS context
//! get, one fact per line (`key<TAB>value`). It runs in its own process with an empty
//! environment, started by `live_check`, so a crash or hang in the library cannot harm the scan.

use std::cell::OnceCell;
use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr};
use std::fmt::Write as _;
use std::ptr::{null, null_mut};

type P = *mut c_void;

/// The library names tried, newest first. Only the system's normal library search is used.
const SONAMES: [&CStr; 3] = [c"libssl.so.4", c"libssl.so.3", c"libssl.so.1.1"];
/// `OPENSSL_INIT_LOAD_CONFIG`: read the configuration file, as libssl does by default.
const INIT_LOAD_CONFIG: u64 = 0x40;
/// `SSL_CTRL_SET_MAX_PROTO_VERSION`.
const CTRL_SET_MAX_PROTO: c_int = 124;
/// `SSL_CTRL_GET_SHARED_GROUP`: with -1 the number of shared groups, else the n-th one.
const CTRL_GET_SHARED_GROUP: c_int = 93;
/// `SSL_CTRL_GET_GROUPS`: how many groups the peer offered.
const CTRL_GET_GROUPS: c_int = 90;
/// `ERR_LIB_SSL`, and two of its reasons: `SSL_R_UNSUPPORTED_PROTOCOL` (no offered version is
/// allowed) and `SSL_R_INVALID_CONFIGURATION_NAME` (no TLS configuration has that name).
const LIB_SSL: c_ulong = 20;
const REASON_UNSUPPORTED_PROTOCOL: c_ulong = 258;
const REASON_INVALID_CONFIGURATION_NAME: c_ulong = 113;
/// `ERR_TXT_STRING`: the error carries a text with details.
const ERR_TXT_STRING: c_int = 0x02;
/// `TLSEXT_nid_unknown`: tells `SSL_group_to_name` that the number is a TLS group number.
const GROUP_ID_FLAG: c_int = 0x0100_0000;
/// `SSL_CTRL_GET_MAX_PROTO_VERSION`.
const CTRL_GET_MAX_PROTO: c_int = 131;
/// `SSL_CONF_FLAG_FILE`, `_CLIENT`, `_SERVER`, `_SHOW_ERRORS`: the flags OpenSSL itself uses to
/// apply the system default (without `_CERTIFICATE`), plus error details.
const CONF_FILE: c_uint = 0x2;
const CONF_CLIENT: c_uint = 0x4;
const CONF_SERVER: c_uint = 0x8;
const CONF_SHOW_ERRORS: c_uint = 0x10;
/// `SSL_CTRL_SET_MIN_PROTO_VERSION`.
const CTRL_SET_MIN_PROTO: c_int = 123;
/// `EVP_PKEY_RSA`, `EVP_PKEY_EC` and `NID_secp384r1`: key types for the test certificates.
const PKEY_RSA: c_int = 6;
const PKEY_EC: c_int = 408;
const NID_P384: c_int = 715;
/// `EVP_PKEY_OP_PARAMGEN | EVP_PKEY_OP_KEYGEN`, `EVP_PKEY_OP_KEYGEN`, and the controls that set an
/// EC curve and an RSA size (used where these are macros, as in OpenSSL 1.1.1).
const OP_PARAMGEN_KEYGEN: c_int = 6;
const OP_KEYGEN: c_int = 4;
const CTRL_EC_CURVE: c_int = 0x1001;
const CTRL_RSA_BITS: c_int = 0x1003;
/// RSA size of the test key: strong enough for security levels 0 to 3.
const RSA_BITS: c_int = 3072;
/// Most rounds of messages a test handshake may take.
const MAX_ROUNDS: usize = 16;
/// TLS versions from oldest to newest (SSL 3.0 to TLS 1.3).
const VERSIONS: [u16; 5] = [0x0300, 0x0301, 0x0302, 0x0303, 0x0304];
/// Most errors read from OpenSSL's error list at one time.
const MAX_ERRORS: usize = 64;

type CertCb = unsafe extern "C" fn(P, P) -> c_int;

/// A certificate callback that does nothing. A test server has no certificate, and OpenSSL picks
/// TLS 1.3 only for a server that has one or has such a callback; the callback itself would run
/// only after the groups are worked out, which is as far as the test handshake goes.
unsafe extern "C" fn no_certificate(_ssl: P, _arg: P) -> c_int {
    1
}

type ErrAll = unsafe extern "C" fn(*mut *const c_char, *mut c_int, *mut *const c_char, *mut *const c_char, *mut c_int) -> c_ulong;
type ErrLineData = unsafe extern "C" fn(*mut *const c_char, *mut c_int, *mut *const c_char, *mut c_int) -> c_ulong;

/// The OpenSSL functions used. Each type matches the function's C declaration in OpenSSL 1.1.1 and 3.x.
struct Api {
    init_ssl: unsafe extern "C" fn(u64, P) -> c_int,
    version: unsafe extern "C" fn(c_int) -> *const c_char,
    client_method: unsafe extern "C" fn() -> P,
    server_method: unsafe extern "C" fn() -> P,
    any_method: unsafe extern "C" fn() -> P,
    ctx_new: unsafe extern "C" fn(P) -> P,
    ssl_new: unsafe extern "C" fn(P) -> P,
    ssl_ctrl: unsafe extern "C" fn(P, c_int, c_long, P) -> c_long,
    ctx_free: Free,
    ssl_free: Free,
    cctx_free: Free,
    sk_free: Free,
    bio_free: unsafe extern "C" fn(P) -> c_int,
    supported_ciphers: unsafe extern "C" fn(P) -> P,
    sk_num: unsafe extern "C" fn(P) -> c_int,
    sk_value: unsafe extern "C" fn(P, c_int) -> P,
    cipher_name: unsafe extern "C" fn(P) -> *const c_char,
    cipher_id: unsafe extern "C" fn(P) -> u16,
    bio_new: unsafe extern "C" fn(P) -> P,
    bio_s_mem: unsafe extern "C" fn() -> P,
    set_bio: unsafe extern "C" fn(P, P, P),
    set_connect_state: unsafe extern "C" fn(P),
    set_accept_state: unsafe extern "C" fn(P),
    set_cert_cb: unsafe extern "C" fn(P, Option<CertCb>, P),
    bio_write: unsafe extern "C" fn(P, *const c_void, c_int) -> c_int,
    nid_name: unsafe extern "C" fn(c_int) -> *const c_char,
    do_handshake: unsafe extern "C" fn(P) -> c_int,
    bio_read: unsafe extern "C" fn(P, P, c_int) -> c_int,
    err_string: unsafe extern "C" fn(c_ulong, *mut c_char, usize),
    /// OpenSSL 3.
    err_all: Option<ErrAll>,
    /// OpenSSL 1.1.1 (still present in most 3.x builds).
    err_line_data: Option<ErrLineData>,
    /// OpenSSL 3 only; without it the groups are reported by number.
    group_name: Option<unsafe extern "C" fn(P, c_int) -> *const c_char>,
    ctx_ctrl: unsafe extern "C" fn(P, c_int, c_long, P) -> c_long,
    cctx_new: unsafe extern "C" fn() -> P,
    cctx_set_flags: unsafe extern "C" fn(P, c_uint) -> c_uint,
    cctx_set_ssl_ctx: unsafe extern "C" fn(P, P),
    conf_cmd: unsafe extern "C" fn(P, *const c_char, *const c_char) -> c_int,
    version_num: unsafe extern "C" fn() -> c_ulong,
    ctx_config: unsafe extern "C" fn(P, *const c_char) -> c_int,
    /// The file the library reads by default, and OpenSSL's public reader for such files.
    conf_file: Option<unsafe extern "C" fn() -> *mut c_char>,
    nconf_new: Option<unsafe extern "C" fn(P) -> P>,
    nconf_load: Option<unsafe extern "C" fn(P, *const c_char, *mut c_long) -> c_int>,
    nconf_get_string: Option<unsafe extern "C" fn(P, *const c_char, *const c_char) -> *const c_char>,
    nconf_get_section: Option<unsafe extern "C" fn(P, *const c_char) -> P>,
    nconf_free: Option<Free>,
    crypto_free: Option<unsafe extern "C" fn(P, *const c_char, c_int)>,
    /// What a real test handshake needs; `None` when the library lacks one of these functions.
    shake: Option<ShakeApi>,
    /// The throwaway test keys, made only if a version before TLS 1.2 needs a test handshake.
    certs: OnceCell<Vec<TestCert>>,
}

/// The OpenSSL functions a test handshake uses: a throwaway key and certificate made in memory,
/// and a peer that accepts every version and cipher.
struct ShakeApi {
    pkey_ctx_new_id: unsafe extern "C" fn(c_int, P) -> P,
    pkey_ctx_free: Free,
    keygen_init: unsafe extern "C" fn(P) -> c_int,
    keygen: unsafe extern "C" fn(P, *mut P) -> c_int,
    pkey_ctx_ctrl: unsafe extern "C" fn(P, c_int, c_int, c_int, c_int, P) -> c_int,
    /// Functions in OpenSSL 3 and later; macros over `pkey_ctx_ctrl` in 1.1.1.
    set_ec_curve: Option<unsafe extern "C" fn(P, c_int) -> c_int>,
    set_rsa_bits: Option<unsafe extern "C" fn(P, c_int) -> c_int>,
    pkey_free: Free,
    x509_new: unsafe extern "C" fn() -> P,
    x509_free: Free,
    x509_set_pubkey: unsafe extern "C" fn(P, P) -> c_int,
    x509_sign: unsafe extern "C" fn(P, P, P) -> c_int,
    sha384: unsafe extern "C" fn() -> P,
    gmtime_adj: unsafe extern "C" fn(P, c_long) -> P,
    not_before: unsafe extern "C" fn(P) -> P,
    not_after: unsafe extern "C" fn(P) -> P,
    use_certificate: unsafe extern "C" fn(P, P) -> c_int,
    use_private_key: unsafe extern "C" fn(P, P) -> c_int,
    set_security_level: unsafe extern "C" fn(P, c_int),
    set_cipher_list: unsafe extern "C" fn(P, *const c_char) -> c_int,
    is_init_finished: unsafe extern "C" fn(P) -> c_int,
    /// `SSL_set_verify`: the test handshakes check versions, not certificates.
    set_verify: unsafe extern "C" fn(P, c_int, P),
}

/// A throwaway key and a certificate for it, made in memory for one run and never written out.
struct TestCert {
    key: Owned,
    cert: Owned,
}

/// An OpenSSL `..._free` function: takes the object, returns nothing.
type Free = unsafe extern "C" fn(P);

/// An object made by OpenSSL, freed with its own `..._free` function when it goes out of use.
/// Without this, about a thousand test connections stay in memory until the child ends.
struct Owned {
    p: P,
    free: Free,
}

impl Owned {
    /// `None` when OpenSSL returned null (nothing to free).
    fn new(p: P, free: Free) -> Option<Self> {
        (!p.is_null()).then_some(Self { p, free })
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `p` was made by OpenSSL, is not null, and `free` is its matching free function;
        // each `Owned` frees its object once.
        unsafe { (self.free)(self.p) }
    }
}

/// A test connection on memory buffers: the SSL object (which owns both buffers) and the buffers
/// it reads from and writes to.
struct Conn {
    ssl: Owned,
    rbio: P,
    wbio: P,
}

/// Which end of a connection a test plays.
#[derive(Clone, Copy)]
enum Side {
    Client,
    Server,
}

/// One setting of the system default: its name (after the first `.`) and value, as C strings.
type Stored = (std::ffi::CString, std::ffi::CString);

/// `CONF_VALUE` from OpenSSL's public `conf.h` (the same in 1.1.1, 3.x and 4.0).
#[repr(C)]
struct ConfValue {
    section: *const c_char,
    name: *const c_char,
    value: *const c_char,
}

struct Lib(P);

impl Lib {
    fn open() -> Option<Self> {
        SONAMES.iter().find_map(|name| {
            // SAFETY: dlopen with a valid C string; a null result means "not found".
            let h = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            (!h.is_null()).then_some(Self(h))
        })
    }

    /// The function `name` as a `T`.
    ///
    /// # Safety
    /// `T` must be the function pointer type that matches the C declaration of `name`.
    unsafe fn sym<T: Copy>(&self, name: &CStr) -> Option<T> {
        assert_eq!(size_of::<T>(), size_of::<P>(), "a function pointer is one pointer wide");
        // SAFETY: valid handle and C string; libssl's own dependencies (libcrypto) are searched too.
        let p = unsafe { libc::dlsym(self.0, name.as_ptr()) };
        // SAFETY: the caller guarantees that `T` is the right function pointer type.
        (!p.is_null()).then(|| unsafe { std::mem::transmute_copy::<P, T>(&p) })
    }

    /// The file the library was loaded from.
    fn path(&self, any_symbol: P) -> Option<String> {
        let mut info = libc::Dl_info { dli_fname: null(), dli_fbase: null_mut(), dli_sname: null(), dli_saddr: null_mut() };
        // SAFETY: `any_symbol` is an address inside the loaded library; `info` is a valid out value.
        let found = unsafe { libc::dladdr(any_symbol, &mut info) } != 0;
        // SAFETY: on success `dli_fname` is a C string owned by the loader.
        (found && !info.dli_fname.is_null()).then(|| text(info.dli_fname))
    }
}

/// A C string from the library as one clean line (no tabs or line breaks).
fn text(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: OpenSSL and the loader return NUL-terminated strings that live as long as needed here.
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy();
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

macro_rules! need {
    ($lib:expr, $name:literal) => {
        // SAFETY: each field type in `Api` matches the C declaration of the named function.
        match unsafe { $lib.sym(cstr!($name)) } {
            Some(f) => f,
            None => return Err(concat!("the library has no ", $name, " function")),
        }
    };
}

macro_rules! cstr {
    ($s:literal) => {
        // A literal with a NUL added; it has no other NUL, so this cannot fail.
        match CStr::from_bytes_with_nul(concat!($s, "\0").as_bytes()) {
            Ok(c) => c,
            Err(_) => unreachable!(),
        }
    };
}

macro_rules! want {
    ($lib:expr, $name:literal) => {
        // SAFETY: each field type in `ShakeApi` matches the C declaration of the named function.
        unsafe { $lib.sym(cstr!($name)) }?
    };
}

impl ShakeApi {
    fn load(lib: &Lib) -> Option<Self> {
        Some(Self {
            pkey_ctx_new_id: want!(lib, "EVP_PKEY_CTX_new_id"),
            pkey_ctx_free: want!(lib, "EVP_PKEY_CTX_free"),
            keygen_init: want!(lib, "EVP_PKEY_keygen_init"),
            keygen: want!(lib, "EVP_PKEY_keygen"),
            pkey_ctx_ctrl: want!(lib, "EVP_PKEY_CTX_ctrl"),
            // SAFETY: the types match the C declarations of these functions (OpenSSL 3 and later).
            set_ec_curve: unsafe { lib.sym(c"EVP_PKEY_CTX_set_ec_paramgen_curve_nid") },
            set_rsa_bits: unsafe { lib.sym(c"EVP_PKEY_CTX_set_rsa_keygen_bits") },
            pkey_free: want!(lib, "EVP_PKEY_free"),
            x509_new: want!(lib, "X509_new"),
            x509_free: want!(lib, "X509_free"),
            x509_set_pubkey: want!(lib, "X509_set_pubkey"),
            x509_sign: want!(lib, "X509_sign"),
            sha384: want!(lib, "EVP_sha384"),
            gmtime_adj: want!(lib, "X509_gmtime_adj"),
            not_before: want!(lib, "X509_getm_notBefore"),
            not_after: want!(lib, "X509_getm_notAfter"),
            use_certificate: want!(lib, "SSL_use_certificate"),
            use_private_key: want!(lib, "SSL_use_PrivateKey"),
            set_security_level: want!(lib, "SSL_CTX_set_security_level"),
            set_cipher_list: want!(lib, "SSL_CTX_set_cipher_list"),
            is_init_finished: want!(lib, "SSL_is_init_finished"),
            set_verify: want!(lib, "SSL_set_verify"),
        })
    }

    /// A new key of type `kind` (RSA 3072 or EC P-384), or `None`.
    fn key(&self, kind: c_int) -> Option<Owned> {
        // SAFETY: OpenSSL's key generation API; the context is freed at the end, the key is owned.
        unsafe {
            let ctx = Owned::new((self.pkey_ctx_new_id)(kind, null_mut()), self.pkey_ctx_free)?;
            if (self.keygen_init)(ctx.p) != 1 {
                return None;
            }
            let set = match (kind, self.set_ec_curve, self.set_rsa_bits) {
                (PKEY_EC, Some(f), _) => f(ctx.p, NID_P384),
                (PKEY_EC, None, _) => (self.pkey_ctx_ctrl)(ctx.p, PKEY_EC, OP_PARAMGEN_KEYGEN, CTRL_EC_CURVE, NID_P384, null_mut()),
                (_, _, Some(f)) => f(ctx.p, RSA_BITS),
                (_, _, None) => (self.pkey_ctx_ctrl)(ctx.p, PKEY_RSA, OP_KEYGEN, CTRL_RSA_BITS, RSA_BITS, null_mut()),
            };
            let mut key: P = null_mut();
            if set <= 0 || (self.keygen)(ctx.p, &mut key) != 1 {
                return None;
            }
            Owned::new(key, self.pkey_free)
        }
    }

    /// A self-signed certificate for a new key of type `kind`, valid for one hour.
    fn test_cert(&self, kind: c_int) -> Option<TestCert> {
        let key = self.key(kind)?;
        // SAFETY: a new certificate filled in and signed with its own key; both are owned.
        unsafe {
            let cert = Owned::new((self.x509_new)(), self.x509_free)?;
            let ok = !(self.gmtime_adj)((self.not_before)(cert.p), 0).is_null()
                && !(self.gmtime_adj)((self.not_after)(cert.p), 3600).is_null()
                && (self.x509_set_pubkey)(cert.p, key.p) == 1
                && (self.x509_sign)(cert.p, key.p, (self.sha384)()) > 0;
            ok.then_some(TestCert { key, cert })
        }
    }
}

impl Api {
    fn load(lib: &Lib) -> Result<Self, &'static str> {
        Ok(Self {
            init_ssl: need!(lib, "OPENSSL_init_ssl"),
            version: need!(lib, "OpenSSL_version"),
            client_method: need!(lib, "TLS_client_method"),
            server_method: need!(lib, "TLS_server_method"),
            any_method: need!(lib, "TLS_method"),
            ctx_new: need!(lib, "SSL_CTX_new"),
            ssl_new: need!(lib, "SSL_new"),
            ssl_ctrl: need!(lib, "SSL_ctrl"),
            ctx_free: need!(lib, "SSL_CTX_free"),
            ssl_free: need!(lib, "SSL_free"),
            cctx_free: need!(lib, "SSL_CONF_CTX_free"),
            sk_free: need!(lib, "OPENSSL_sk_free"),
            bio_free: need!(lib, "BIO_free"),
            supported_ciphers: need!(lib, "SSL_get1_supported_ciphers"),
            sk_num: need!(lib, "OPENSSL_sk_num"),
            sk_value: need!(lib, "OPENSSL_sk_value"),
            cipher_name: need!(lib, "SSL_CIPHER_get_name"),
            cipher_id: need!(lib, "SSL_CIPHER_get_protocol_id"),
            bio_new: need!(lib, "BIO_new"),
            bio_s_mem: need!(lib, "BIO_s_mem"),
            set_bio: need!(lib, "SSL_set_bio"),
            set_connect_state: need!(lib, "SSL_set_connect_state"),
            set_accept_state: need!(lib, "SSL_set_accept_state"),
            set_cert_cb: need!(lib, "SSL_set_cert_cb"),
            bio_write: need!(lib, "BIO_write"),
            nid_name: need!(lib, "OBJ_nid2sn"),
            do_handshake: need!(lib, "SSL_do_handshake"),
            bio_read: need!(lib, "BIO_read"),
            err_string: need!(lib, "ERR_error_string_n"),
            // SAFETY: the types match the C declarations of these functions.
            err_all: unsafe { lib.sym(c"ERR_get_error_all") },
            err_line_data: unsafe { lib.sym(c"ERR_get_error_line_data") },
            group_name: unsafe { lib.sym(c"SSL_group_to_name") },
            ctx_ctrl: need!(lib, "SSL_CTX_ctrl"),
            cctx_new: need!(lib, "SSL_CONF_CTX_new"),
            cctx_set_flags: need!(lib, "SSL_CONF_CTX_set_flags"),
            cctx_set_ssl_ctx: need!(lib, "SSL_CONF_CTX_set_ssl_ctx"),
            conf_cmd: need!(lib, "SSL_CONF_cmd"),
            version_num: need!(lib, "OpenSSL_version_num"),
            ctx_config: need!(lib, "SSL_CTX_config"),
            // SAFETY: the types match the C declarations of these public functions.
            conf_file: unsafe { lib.sym(c"CONF_get1_default_config_file") },
            nconf_new: unsafe { lib.sym(c"NCONF_new") },
            nconf_load: unsafe { lib.sym(c"NCONF_load") },
            nconf_get_string: unsafe { lib.sym(c"NCONF_get_string") },
            nconf_get_section: unsafe { lib.sym(c"NCONF_get_section") },
            nconf_free: unsafe { lib.sym(c"NCONF_free") },
            crypto_free: unsafe { lib.sym(c"CRYPTO_free") },
            shake: ShakeApi::load(lib),
            certs: OnceCell::new(),
        })
    }

    /// True when `code` is the SSL library's error `reason`. OpenSSL 3 and later keep the library
    /// number from bit 23 and the reason in the low 23 bits; 1.1.1 from bit 24 and the low 12 bits.
    fn is_ssl_reason(&self, code: c_ulong, reason: c_ulong) -> bool {
        // SAFETY: OpenSSL_version_num takes nothing and returns a number.
        let three = unsafe { (self.version_num)() } >= 0x3000_0000;
        let (lib, why) = if three { ((code >> 23) & 0xff, code & 0x7f_ffff) } else { ((code >> 24) & 0xff, code & 0xfff) };
        // A system error (top bit set in OpenSSL 3) is never an SSL error.
        code & 0x8000_0000 == 0 && lib == LIB_SSL && why == reason
    }

    /// Takes every error OpenSSL has queued: its code, and its text with details.
    fn errors(&self) -> Vec<(c_ulong, String)> {
        let mut out = Vec::new();
        while out.len() < MAX_ERRORS {
            let (mut data, mut flags): (*const c_char, c_int) = (null(), 0);
            // SAFETY: OpenSSL accepts null for the file, line and function outputs.
            let code = unsafe {
                match (self.err_all, self.err_line_data) {
                    (Some(f), _) => f(null_mut(), null_mut(), null_mut(), &mut data, &mut flags),
                    (None, Some(f)) => f(null_mut(), null_mut(), &mut data, &mut flags),
                    (None, None) => 0,
                }
            };
            if code == 0 {
                break;
            }
            let mut buf = [0 as c_char; 256];
            // SAFETY: the buffer and its length are valid; OpenSSL ends the text with NUL.
            unsafe { (self.err_string)(code, buf.as_mut_ptr(), buf.len()) };
            let mut line = text(buf.as_ptr());
            if flags & ERR_TXT_STRING != 0 && !data.is_null() {
                let _ = write!(line, " ({})", without_value(text(data)));
            }
            out.push((code, line));
        }
        out
    }

    /// A new context for `method`.
    fn context(&self, method: P) -> Option<Owned> {
        // SAFETY: a method from TLS_client_method, TLS_server_method or TLS_method.
        Owned::new(unsafe { (self.ctx_new)(method) }, self.ctx_free)
    }

    /// A new connection on `ctx` with two memory buffers; `None` when OpenSSL could not make one.
    fn connection(&self, ctx: P) -> Option<Conn> {
        // SAFETY: `ctx` is a live context; the buffers are handed to the SSL object, which frees
        // them with itself; a buffer that cannot be handed over is freed here.
        unsafe {
            let ssl = Owned::new((self.ssl_new)(ctx), self.ssl_free);
            let (rbio, wbio) = ((self.bio_new)((self.bio_s_mem)()), (self.bio_new)((self.bio_s_mem)()));
            match ssl {
                Some(ssl) if !rbio.is_null() && !wbio.is_null() => {
                    (self.set_bio)(ssl.p, rbio, wbio);
                    Some(Conn { ssl, rbio, wbio })
                }
                _ => {
                    [rbio, wbio].into_iter().filter(|b| !b.is_null()).for_each(|b| {
                        (self.bio_free)(b);
                    });
                    None
                }
            }
        }
    }

    /// The ciphers a connection on `ssl` can really use: OpenSSL leaves out those its version
    /// range or security level rules out. Lines `cipher<TAB>12|13<TAB>name`.
    fn usable_ciphers(&self, ssl: P, out: &mut String) -> usize {
        // SAFETY: `ssl` is a live SSL object; the returned list (not its ciphers) is ours to free.
        let Some(owned) = Owned::new(unsafe { (self.supported_ciphers)(ssl) }, self.sk_free) else { return 0 };
        let list = owned.p;
        // SAFETY: `list` is a valid OpenSSL stack of SSL_CIPHER.
        let n = unsafe { (self.sk_num)(list) }.max(0);
        for i in 0..n {
            // SAFETY: `i` is within the stack; each entry is an SSL_CIPHER.
            let (name, id) = unsafe {
                let c = (self.sk_value)(list, i);
                (text((self.cipher_name)(c)), (self.cipher_id)(c))
            };
            // TLS 1.3 suites are numbered 0x13xx (RFC 8446 §B.4).
            let tls = if id >> 8 == 0x13 { 13 } else { 12 };
            let _ = writeln!(out, "cipher\t{tls}\t{name}");
        }
        usize::try_from(n).unwrap_or(0)
    }

    /// The oldest version a connection can use: with the newest version capped at each version in
    /// turn, the first one that leaves a usable cipher. OpenSSL works out the allowed range itself
    /// (its settings, options, holes and security level), so this follows its own rules.
    /// A usable cipher is not enough below TLS 1.2: those versions sign with SHA-1 or MD5+SHA-1,
    /// which OpenSSL 3 refuses from security level 1. So an older version counts only when a real
    /// handshake at that version completes. `Err` holds why that could not be tested.
    fn oldest_version(&self, ctx: P, side: Side) -> Result<Option<u16>, String> {
        for v in VERSIONS {
            if !self.version_has_ciphers(ctx, v) {
                continue;
            }
            if v >= 0x0303 {
                return Ok(Some(v));
            }
            let certs = self.certs.get_or_init(|| self.test_certs());
            if certs.is_empty() {
                return Err(String::from("OpenSSL could not make a test key to check whether versions before TLS 1.2 really work"));
            }
            if certs.iter().any(|c| self.handshake_works(ctx, side, v, c)) {
                return Ok(Some(v));
            }
        }
        Ok(None)
    }

    /// Throwaway keys for the test handshakes (RSA and ECDSA, since a cipher list may allow only
    /// one of them), made the first time a version before TLS 1.2 needs testing.
    fn test_certs(&self) -> Vec<TestCert> {
        let certs = self.shake.as_ref().map_or_else(Vec::new, |s| [PKEY_RSA, PKEY_EC].into_iter().filter_map(|k| s.test_cert(k)).collect());
        self.errors();
        certs
    }

    /// True when a connection on `ctx`, with its newest version capped at `v`, has a usable cipher.
    fn version_has_ciphers(&self, ctx: P, v: u16) -> bool {
        // SAFETY: `ctx` is a live context; the SSL object is freed at the end of this test.
        let Some(owned) = Owned::new(unsafe { (self.ssl_new)(ctx) }, self.ssl_free) else { return false };
        let capped = self.cap(owned.p, v);
        self.errors();
        let mut ignore = String::new();
        capped && self.usable_ciphers(owned.p, &mut ignore) > 0
    }

    /// Caps the newest version of `ssl` at `v`. A build without this version (OpenSSL 4 has no
    /// SSL 3.0) refuses it and keeps its old limit, so the limit is read back.
    fn cap(&self, ssl: P, v: u16) -> bool {
        // SAFETY: SSL_ctrl with the "set newest version" and "get newest version" commands.
        unsafe {
            (self.ssl_ctrl)(ssl, CTRL_SET_MAX_PROTO, c_long::from(v), null_mut()) == 1
                && (self.ssl_ctrl)(ssl, CTRL_GET_MAX_PROTO, 0, null_mut()) == c_long::from(v)
        }
    }

    /// True when a real handshake at version `v` completes between a connection on `ctx` (in the
    /// role `side`) and a peer that accepts every version and cipher (security level 0). The
    /// server side uses the test certificate; nothing leaves the process.
    fn handshake_works(&self, ctx: P, side: Side, v: u16, cert: &TestCert) -> bool {
        let Some(shake) = &self.shake else { return false };
        // SAFETY: a static method table.
        let Some(peer_ctx) = self.context(unsafe { (self.any_method)() }) else { return false };
        // SAFETY: settings on the new peer context: every version, every cipher, security level 0.
        unsafe {
            (shake.set_security_level)(peer_ctx.p, 0);
            (shake.set_cipher_list)(peer_ctx.p, c"ALL:@SECLEVEL=0".as_ptr());
            (self.ctx_ctrl)(peer_ctx.p, CTRL_SET_MIN_PROTO, 0, null_mut());
        }
        let (Some(tested), Some(peer)) = (self.connection(ctx), self.connection(peer_ctx.p)) else { return false };
        let (client, server) = match side {
            Side::Client => (&tested, &peer),
            Side::Server => (&peer, &tested),
        };
        // Only whether the version is accepted counts: a setting that asks for or checks
        // certificates (VerifyMode) would fail the test handshake for another reason, while real
        // peers with the right certificates still get this version.
        // SAFETY: live SSL objects; SSL_VERIFY_NONE with no callback.
        unsafe {
            (shake.set_verify)(client.ssl.p, 0, null_mut());
            (shake.set_verify)(server.ssl.p, 0, null_mut());
        }
        // SAFETY: live SSL objects; the certificate and key are copied by reference count.
        let ready = self.cap(tested.ssl.p, v)
            && unsafe {
                (shake.use_certificate)(server.ssl.p, cert.cert.p) == 1 && (shake.use_private_key)(server.ssl.p, cert.key.p) == 1
            };
        let done = ready && self.pump(shake, client, server);
        self.errors();
        done
    }

    /// Runs a handshake between two connections on memory buffers, passing each side's output to
    /// the other, until both have finished or nothing moves.
    fn pump(&self, shake: &ShakeApi, client: &Conn, server: &Conn) -> bool {
        // SAFETY: live SSL objects on memory buffers.
        unsafe {
            (self.set_connect_state)(client.ssl.p);
            (self.set_accept_state)(server.ssl.p);
        }
        for _ in 0..MAX_ROUNDS {
            // SAFETY: as above.
            unsafe {
                (self.do_handshake)(client.ssl.p);
                let a = self.pass(client.wbio, server.rbio);
                (self.do_handshake)(server.ssl.p);
                let b = self.pass(server.wbio, client.rbio);
                if (shake.is_init_finished)(client.ssl.p) == 1 && (shake.is_init_finished)(server.ssl.p) == 1 {
                    return true;
                }
                if a == 0 && b == 0 {
                    return false;
                }
            }
        }
        false
    }

    /// Moves every byte waiting in `from` to `to`; returns how many.
    fn pass(&self, from: P, to: P) -> usize {
        let mut buf = [0u8; 4096];
        let mut moved = 0;
        loop {
            // SAFETY: reading at most `buf.len()` bytes into `buf`, then writing them on.
            let n = unsafe { (self.bio_read)(from, buf.as_mut_ptr().cast(), buf.len() as c_int) };
            let Ok(len) = usize::try_from(n) else { return moved };
            if len == 0 {
                return moved;
            }
            // SAFETY: `len` bytes of `buf` are filled.
            unsafe { (self.bio_write)(to, buf.as_ptr().cast(), n) };
            moved += len;
        }
    }

    /// The groups a client offers, read from the ClientHello it writes into memory. Writes
    /// `groups<TAB>count`, then one `group` line each, or `groups-unknown` with the reason.
    fn client_groups(&self, ctx: P, out: &mut String) {
        let Some(conn) = self.connection(ctx) else {
            let _ = writeln!(out, "groups-unknown\tOpenSSL could not create a test connection");
            return;
        };
        let (ssl, wbio) = (conn.ssl.p, conn.wbio);
        // SAFETY: a client SSL object on memory buffers; the handshake only writes into `wbio`
        // and stops, waiting for an answer that never comes.
        unsafe {
            (self.set_connect_state)(ssl);
            (self.do_handshake)(ssl);
        }
        let mut bytes = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: reading at most `buf.len()` bytes into `buf`.
            let n = unsafe { (self.bio_read)(wbio, buf.as_mut_ptr().cast(), buf.len() as c_int) };
            let Ok(n) = usize::try_from(n) else { break };
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        self.errors();
        match crate::hello::offered_groups(&bytes) {
            Ok(ids) => {
                let names = match self.group_name {
                    Some(_) => ids.iter().map(|&id| self.group(ssl, id)).collect(),
                    None => self.names_from_test_server(&bytes, ids.len()).unwrap_or_else(|| ids.iter().map(|&id| self.group(ssl, id)).collect()),
                };
                let _ = writeln!(out, "groups\t{}", names.len());
                names.iter().for_each(|n| {
                    let _ = writeln!(out, "group\t{n}");
                });
            }
            Err(why) => {
                let _ = writeln!(out, "groups-unknown\t{why}");
            }
        }
    }

    /// The groups a server accepts. A test server is sent ClientHellos that together offer every
    /// group number (1 to 65535), once for TLS 1.3 and once for TLS 1.2 and older (some groups are
    /// allowed in only one of them). OpenSSL then lists the groups both sides share: the server's
    /// own groups that its settings, security level and version allow.
    fn server_groups(&self, ctx: P, out: &mut String) {
        use crate::hello::{TLS12_AND_OLDER, TLS13_ONLY};
        let mut names: Vec<String> = Vec::new();
        let mut answered = false;
        for versions in [TLS13_ONLY, TLS12_AND_OLDER] {
            match self.family_groups(ctx, versions) {
                Ok(Some(found)) => {
                    answered = true;
                    found.into_iter().for_each(|n| if !names.contains(&n) { names.push(n) });
                }
                Ok(None) => {}
                Err(why) => {
                    let _ = writeln!(out, "groups-unknown\t{why}");
                    return;
                }
            }
        }
        if !answered {
            let _ = writeln!(out, "groups-unknown\tthe test server accepted none of the TLS versions offered");
            return;
        }
        let _ = writeln!(out, "groups\t{}", names.len());
        names.iter().for_each(|n| {
            let _ = writeln!(out, "group\t{n}");
        });
    }

    /// The server's groups for one set of versions; `None` when it allows none of them.
    fn family_groups(&self, ctx: P, versions: &[u16]) -> Result<Option<Vec<String>>, String> {
        let all: Vec<u16> = (1..=u16::MAX).collect();
        let (mut found, mut refused, mut asked) = (Vec::new(), 0, 0);
        for chunk in all.chunks(crate::hello::GROUPS_PER_HELLO) {
            asked += 1;
            match self.shared_groups(ctx, &crate::hello::test_client_hello(chunk, versions), chunk.len())? {
                Some(names) => found.extend(names),
                None => refused += 1,
            }
        }
        match refused {
            0 => Ok(Some(found)),
            r if r == asked => Ok(None),
            _ => Err(String::from("the test server refused some test connections but not others")),
        }
    }

    /// One test connection: the shared groups, `None` when the server allows none of the offered
    /// versions, or an error when it did not read every group offered.
    fn shared_groups(&self, ctx: P, hello: &[u8], sent: usize) -> Result<Option<Vec<String>>, String> {
        let len = c_int::try_from(hello.len()).map_err(|_| String::from("a test message is too long"))?;
        let conn = self.connection(ctx).ok_or_else(|| String::from("OpenSSL could not create a test connection"))?;
        let ssl = conn.ssl.p;
        // SAFETY: a server SSL object reading the ClientHello from a memory BIO; the handshake
        // stops at the first answer it would send.
        unsafe {
            (self.bio_write)(conn.rbio, hello.as_ptr().cast(), len);
            (self.set_accept_state)(ssl);
            (self.set_cert_cb)(ssl, Some(no_certificate), null_mut());
            (self.do_handshake)(ssl);
            let errors = self.errors();
            let received = (self.ssl_ctrl)(ssl, CTRL_GET_GROUPS, 0, null_mut());
            if received == 0 && errors.iter().any(|(code, _)| self.is_ssl_reason(*code, REASON_UNSUPPORTED_PROTOCOL)) {
                return Ok(None);
            }
            if usize::try_from(received).ok() != Some(sent) {
                let why: Vec<&str> = errors.iter().map(|(_, t)| t.as_str()).collect();
                return Err(format!("the test server read {received} of {sent} groups offered ({})", why.join("; ")));
            }
            let n = (self.ssl_ctrl)(ssl, CTRL_GET_SHARED_GROUP, -1, null_mut());
            let names = (0..n.max(0))
                .map(|i| {
                    let nid = (self.ssl_ctrl)(ssl, CTRL_GET_SHARED_GROUP, i, null_mut()) as c_int;
                    let by_tls = self.group_name.map_or(null(), |f| f(ssl, nid));
                    if by_tls.is_null() { text((self.nid_name)(nid)) } else { text(by_tls) }
                })
                .collect();
            Ok(Some(names))
        }
    }

    /// Names for the groups in a client's own ClientHello, for libraries without
    /// `SSL_group_to_name` (OpenSSL 1.1.1): a test server reads the message, and OpenSSL gives its
    /// internal id for every group the client offered, which has a short name. None when the test
    /// server did not read every group.
    fn names_from_test_server(&self, hello: &[u8], count: usize) -> Option<Vec<String>> {
        let len = c_int::try_from(hello.len()).ok()?;
        // SAFETY: a server SSL object reading a ClientHello from a memory BIO; `ids` has room for
        // every group OpenSSL reports, as checked before it is filled.
        let ctx = self.context(unsafe { (self.server_method)() })?;
        let conn = self.connection(ctx.p)?;
        let ssl = conn.ssl.p;
        unsafe {
            (self.bio_write)(conn.rbio, hello.as_ptr().cast(), len);
            (self.set_accept_state)(ssl);
            (self.set_cert_cb)(ssl, Some(no_certificate), null_mut());
            (self.do_handshake)(ssl);
            self.errors();
            if usize::try_from((self.ssl_ctrl)(ssl, CTRL_GET_GROUPS, 0, null_mut())).ok() != Some(count) {
                return None;
            }
            let mut ids: Vec<c_int> = vec![0; count];
            (self.ssl_ctrl)(ssl, CTRL_GET_GROUPS, 0, ids.as_mut_ptr().cast());
            let names = ids.iter().map(|&nid| {
                // A group OpenSSL does not know comes back as its number with this flag set.
                if nid & GROUP_ID_FLAG != 0 { format!("0x{:04x}", nid & 0xffff) } else { text((self.nid_name)(nid)) }
            });
            Some(names.collect())
        }
    }

    /// OpenSSL's own name for a group number, or the number when it has none.
    fn group(&self, ssl: P, id: u16) -> String {
        // SAFETY: SSL_group_to_name takes a live SSL object and a flagged group number.
        let name = self.group_name.map_or(null(), |f| unsafe { f(ssl, GROUP_ID_FLAG | c_int::from(id)) });
        if name.is_null() { format!("0x{id:04x}") } else { text(name) }
    }

    /// The settings of the system default, `None` when OpenSSL loaded none. The library itself
    /// says whether it loaded one (`SSL_CTX_config` knows the name `system_default` only then);
    /// the settings are then read with OpenSSL's own public reader from the same file, following
    /// the same chain (`openssl_conf`, its `ssl_conf` line, the `system_default` line).
    fn stored(&self, method: P, file: *const c_char) -> Result<Option<Vec<Stored>>, String> {
        self.errors();
        // SAFETY: a new context, given the name of a TLS configuration as a C string.
        let applied = self.context(method).is_some_and(|ctx| unsafe { (self.ctx_config)(ctx.p, c"system_default".as_ptr()) } == 1);
        let errors = self.errors();
        if !applied && errors.iter().any(|(code, _)| self.is_ssl_reason(*code, REASON_INVALID_CONFIGURATION_NAME)) {
            return Ok(None);
        }
        let (Some(new), Some(load), Some(get_string), Some(get_section), Some(free)) =
            (self.nconf_new, self.nconf_load, self.nconf_get_string, self.nconf_get_section, self.nconf_free)
        else {
            return Err(String::from("this OpenSSL lacks its public configuration reader"));
        };
        if file.is_null() {
            return Err(String::from("OpenSSL did not name its configuration file"));
        }
        // SAFETY: OpenSSL's public configuration reader; every string and list it returns lives
        // as long as `conf`, and each is copied before `conf` is freed at the end.
        unsafe {
            let Some(owned) = Owned::new(new(null_mut()), free) else {
                return Err(String::from("OpenSSL could not make a configuration reader"));
            };
            let conf = owned.p;
            let mut line: c_long = 0;
            if load(conf, file, &mut line) == 0 {
                self.errors();
                return Err(format!("OpenSSL could not read its configuration file again (line {line})"));
            }
            let entries = |section: *const c_char| -> Vec<(String, std::ffi::CString)> {
                let list = if section.is_null() { null_mut() } else { get_section(conf, section) };
                let n = if list.is_null() { 0 } else { (self.sk_num)(list).max(0) };
                (0..n)
                    .map(|i| {
                        let v = (self.sk_value)(list, i).cast::<ConfValue>();
                        (text((*v).name), CStr::from_ptr((*v).value).to_owned())
                    })
                    .collect()
            };
            let init = get_string(conf, null(), c"openssl_conf".as_ptr());
            self.errors();
            let ssl: Vec<_> = entries(init)
                .into_iter()
                .filter(|(name, _)| name.rsplit_once('.').map_or(name.as_str(), |(m, _)| m) == "ssl_conf")
                .collect();
            let [(_, ssl_section)] = ssl.as_slice() else {
                return Err(format!("OpenSSL loaded a system default, but its file has {} ssl_conf lines", ssl.len()));
            };
            let Some((_, commands)) = entries(ssl_section.as_ptr()).into_iter().find(|(n, _)| n == "system_default") else {
                return Err(String::from("OpenSSL loaded a system default, but its file has no system_default line"));
            };
            let list = entries(commands.as_ptr())
                .into_iter()
                .map(|(name, value)| {
                    let command = name.split_once('.').map_or(name.as_str(), |(_, c)| c);
                    (std::ffi::CString::new(command).unwrap_or_default(), value)
                })
                .collect();
            Ok(Some(list))
        }
    }

    /// Applies each stored setting on its own to a new context, with the flags OpenSSL uses for
    /// the system default, and writes `accept<TAB>index<TAB>ok` or the error OpenSSL gave.
    fn replay(&self, method: P, flags: c_uint, stored: &[Stored], out: &mut String) {
        let Some(ctx) = self.context(method) else { return };
        // SAFETY: a new configuration context, freed at the end; each setting is a pair of C strings.
        let Some(cctx) = Owned::new(unsafe { (self.cctx_new)() }, self.cctx_free) else { return };
        unsafe {
            (self.cctx_set_flags)(cctx.p, CONF_FILE | CONF_SHOW_ERRORS | flags);
            (self.cctx_set_ssl_ctx)(cctx.p, ctx.p);
            for (i, (cmd, arg)) in stored.iter().enumerate() {
                self.errors();
                let rv = (self.conf_cmd)(cctx.p, cmd.as_ptr(), arg.as_ptr());
                let errors: Vec<String> = self.errors().into_iter().map(|(_, t)| t).collect();
                let why = match rv {
                    rv if rv > 0 => String::from("ok"),
                    -2 => format!("unknown setting {}", errors.join("; ")),
                    -3 => format!("missing value {}", errors.join("; ")),
                    _ => format!("bad value {}", errors.join("; ")),
                };
                let _ = writeln!(out, "accept\t{i}\t{}", why.trim_end());
            }
        }
    }

    /// One context used in one role: the errors OpenSSL reported while applying its settings to
    /// the new context, then the results.
    fn role(&self, name: &str, method: P, side: Side, flags: c_uint, stored: Option<&[Stored]>, out: &mut String) {
        let _ = writeln!(out, "role\t{name}");
        self.errors();
        let owned = self.context(method);
        for (_, e) in self.errors() {
            let _ = writeln!(out, "config-refused\t{e}");
        }
        let Some(owned) = owned else {
            let _ = writeln!(out, "failed\tOpenSSL could not create a TLS context");
            return;
        };
        let ctx = owned.p;
        // SAFETY: `ctx` is a live context; the SSL object is freed after its ciphers are read.
        if let Some(ssl) = Owned::new(unsafe { (self.ssl_new)(ctx) }, self.ssl_free) {
            self.usable_ciphers(ssl.p, out);
        }
        match self.oldest_version(ctx, side) {
            Ok(Some(v)) => writeln!(out, "oldest\t{v:04x}"),
            Ok(None) => writeln!(out, "oldest\tnone"),
            Err(why) => writeln!(out, "oldest-unknown\t{why}"),
        }
        .ok();
        match side {
            Side::Client => self.client_groups(ctx, out),
            Side::Server => self.server_groups(ctx, out),
        }
        self.errors();
        if let Some(stored) = stored {
            self.replay(method, flags, stored, out);
        }
    }
}

/// Why no library was loaded. Only a dynamic Linux build can say the library is missing: a
/// static build (e.g. the musl release) cannot load any library, and other systems (e.g.
/// macOS) name the library differently, so there it may well be installed.
const MISSING: &str = if cfg!(target_feature = "crt-static") {
    "missing\tthis is a static build, which cannot load the system's OpenSSL library; use the dynamic (gnu) build for the live check\n"
} else if cfg!(target_os = "linux") {
    "missing\tno OpenSSL 4, 3 or 1.1 library (libssl.so.4, libssl.so.3, libssl.so.1.1) was found\n"
} else {
    "missing\tthe live check looks only for Linux's OpenSSL library names, so it does not run on this system\n"
};

/// Runs the check and returns its lines. Every object OpenSSL makes for a test is freed after it.
pub fn run() -> String {
    let mut out = String::new();
    let Some(lib) = Lib::open() else {
        out.push_str(MISSING);
        return out;
    };
    let api = match Api::load(&lib) {
        Ok(api) => api,
        Err(why) => {
            let _ = writeln!(out, "failed\t{why}");
            return out;
        }
    };
    let _ = writeln!(out, "library\t{}", lib.path(api.ctx_new as P).unwrap_or_default());
    // SAFETY: OpenSSL_version(OPENSSL_VERSION) returns a static string.
    let _ = writeln!(out, "version\t{}", text(unsafe { (api.version)(0) }));
    // SAFETY: the function returns a new C string (left to process exit) or null.
    let conf_file = api.conf_file.map_or(null_mut(), |f| unsafe { f() });
    let _ = writeln!(out, "conf-file\t{}", text(conf_file));
    // SAFETY: library start-up with configuration loading, as a program's first TLS call does.
    unsafe { (api.init_ssl)(INIT_LOAD_CONFIG, null_mut()) };
    for (_, e) in api.errors() {
        let _ = writeln!(out, "config-error\t{e}");
    }
    // SAFETY: a static method table.
    let stored = api.stored(unsafe { (api.client_method)() }, conf_file);
    match &stored {
        Ok(Some(list)) => {
            let _ = writeln!(out, "stored\t{}", list.len());
            for (cmd, arg) in list {
                let _ = writeln!(out, "command\t{}\t{}", text(cmd.as_ptr()), text(arg.as_ptr()));
            }
        }
        Ok(None) => out.push_str("stored\tnone\n"),
        Err(why) => {
            let _ = writeln!(out, "stored-unknown\t{why}");
        }
    }
    let stored = stored.ok().flatten();
    let stored = stored.as_deref();
    // SAFETY: these return static method tables.
    let (client, server, any) = unsafe { ((api.client_method)(), (api.server_method)(), (api.any_method)()) };
    api.role("client", client, Side::Client, CONF_CLIENT, stored, &mut out);
    api.role("server", server, Side::Server, CONF_SERVER, stored, &mut out);
    // A context made for both roles (TLS_method), as many servers such as nginx make: OpenSSL
    // applies server-only settings to it too, so its client side can differ from a pure client.
    let both = CONF_CLIENT | CONF_SERVER;
    api.role("client (TLS_method)", any, Side::Client, both, stored, &mut out);
    api.role("server (TLS_method)", any, Side::Server, both, stored, &mut out);
    if let (Some(free), false) = (api.crypto_free, conf_file.is_null()) {
        // SAFETY: the string came from CONF_get1_default_config_file and is not used again.
        unsafe { free(conf_file.cast(), c"probe".as_ptr(), 0) };
    }
    out
}

/// Whether this build stops applying the system default at a refused setting. Run with
/// `OPENSSL_CONF` naming a test file whose system default holds an unknown setting and then
/// `MaxProtocol = TLSv1.2`: the newest version is TLS 1.2 only if OpenSSL went on.
pub fn stop_test() -> String {
    let Some(lib) = Lib::open() else { return String::from("stops\tunknown\n") };
    let Ok(api) = Api::load(&lib) else { return String::from("stops\tunknown\n") };
    // SAFETY: start-up with configuration loading, a new client context, and a read of its
    // newest version.
    let newest = unsafe {
        (api.init_ssl)(INIT_LOAD_CONFIG, null_mut());
        api.context((api.client_method)()).map_or(-1, |ctx| (api.ctx_ctrl)(ctx.p, CTRL_GET_MAX_PROTO, 0, null_mut()))
    };
    match newest {
        0x0303 => String::from("stops\tno\n"),
        0 => String::from("stops\tyes\n"),
        _ => String::from("stops\tunknown\n"),
    }
}
/// The details OpenSSL adds to an error, without the setting's value. OpenSSL writes
/// `cmd=<name>, value=<value>` or `section=<s>, cmd=<name>, arg=<value>`; the text is cut at
/// whichever comes first, and a value is never shown in a report.
fn without_value(mut details: String) -> String {
    let cut = ["value=", "arg="].iter().filter_map(|k| details.find(k)).min();
    if let Some(i) = cut {
        details.truncate(i);
        details.push_str("value not shown");
    }
    details
}


#[cfg(test)]
mod value_tests {
    #[test]
    fn only_a_dynamic_linux_build_says_the_library_is_missing() {
        let static_build = cfg!(target_feature = "crt-static");
        let dynamic_linux = !static_build && cfg!(target_os = "linux");
        assert_eq!(super::MISSING.contains("static build"), static_build);
        assert_eq!(super::MISSING.contains("was found"), dynamic_linux);
        assert_eq!(super::MISSING.contains("does not run on this system"), !static_build && !dynamic_linux);
    }

    #[test]
    fn error_details_never_show_a_value() {
        let d = super::without_value(String::from("cmd=Groups, value=secret, more"));
        assert_eq!(d, "cmd=Groups, value not shown");
        assert_eq!(super::without_value(String::from("cmd=NumTickets")), "cmd=NumTickets");
        let d = super::without_value(String::from("section=system_default_sect, cmd=Groups, arg=secret, value=x"));
        assert_eq!(d, "section=system_default_sect, cmd=Groups, value not shown");
    }
}
