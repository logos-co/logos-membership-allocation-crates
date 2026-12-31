use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread::ThreadId;
use std::time::Duration;

use base64::Engine;
use serde_json::Value;

pub const LIBP2P_MODULE: &str = "libp2p_module";

pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn bstr(bytes: &[u8]) -> Value {
    serde_json::json!({ "_bytes": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes) })
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("base64 decode: {e}"))
}

#[cfg(not(any(test, feature = "test-fake")))]
mod ffi {
    use std::ffi::{c_char, c_int, c_void};

    #[repr(C)]
    pub struct LpClient {
        _private: [u8; 0],
    }

    pub type LpResultCb = extern "C" fn(ok: c_int, json: *const c_char, user_data: *mut c_void);

    extern "C" {
        pub fn lp_client_create(
            target_module: *const c_char,
            origin_module: *const c_char,
            target_transport_json: *const c_char,
            capability_transport_json: *const c_char,
        ) -> *mut LpClient;
        pub fn lp_invoke(
            client: *mut LpClient,
            method: *const c_char,
            args_json: *const c_char,
            timeout_ms: c_int,
            out_result_json: *mut *mut c_char,
            out_error_json: *mut *mut c_char,
        ) -> c_int;
        pub fn lp_invoke_async(
            client: *mut LpClient,
            method: *const c_char,
            args_json: *const c_char,
            timeout_ms: c_int,
            cb: LpResultCb,
            user_data: *mut c_void,
        ) -> c_int;
        pub fn lp_string_free(s: *mut c_char);
    }

    pub const LP_OK: c_int = 0;
}

#[cfg(any(test, feature = "test-fake"))]
mod ffi {
    use std::ffi::{c_char, c_int, c_void};

    #[repr(C)]
    pub struct LpClient {
        _private: [u8; 0],
    }

    pub type LpResultCb = extern "C" fn(ok: c_int, json: *const c_char, user_data: *mut c_void);

    pub unsafe fn lp_client_create(
        _t: *const c_char,
        _o: *const c_char,
        _tt: *const c_char,
        _ct: *const c_char,
    ) -> *mut LpClient {
        std::ptr::null_mut()
    }
    pub unsafe fn lp_invoke(
        _c: *mut LpClient,
        _m: *const c_char,
        _a: *const c_char,
        _t: c_int,
        _r: *mut *mut c_char,
        _e: *mut *mut c_char,
    ) -> c_int {
        -3
    }
    pub unsafe fn lp_invoke_async(
        _c: *mut LpClient,
        _m: *const c_char,
        _a: *const c_char,
        _t: c_int,
        _cb: LpResultCb,
        _u: *mut c_void,
    ) -> c_int {
        -3
    }
    pub unsafe fn lp_string_free(_s: *mut c_char) {}

    pub const LP_OK: c_int = 0;
}

struct ClientHandle(*mut ffi::LpClient);
// SAFETY: the wrapped `lp_client*` is never destroyed (nothing in this crate
// calls `lp_client_destroy`), so it is valid for the rest of the process, and
// logos_protocol.h makes handles thread-safe per handle ("calls on one handle
// may be made from any thread"). Moving it to the serve worker is sound.
unsafe impl Send for ClientHandle {}

static CLIENTS: Mutex<Option<HashMap<String, ClientHandle>>> = Mutex::new(None);
static OWNER: OnceLock<ThreadId> = OnceLock::new();
static ORIGIN: OnceLock<String> = OnceLock::new();
static ANY_THREAD: AtomicBool = AtomicBool::new(false);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn origin() -> &'static str {
    ORIGIN.get().map(String::as_str).unwrap_or("core")
}

fn create_client(target: &str) -> bool {
    let (Ok(t), Ok(o)) = (CString::new(target), CString::new(origin())) else {
        return false;
    };
    // SAFETY: `t` and `o` are NUL-terminated and outlive the call, which borrows
    // its `const char*` inputs only for its duration; NULL transports select the
    // process default. The handle is null-checked below and never destroyed.
    let raw = unsafe {
        ffi::lp_client_create(t.as_ptr(), o.as_ptr(), std::ptr::null(), std::ptr::null())
    };
    if raw.is_null() {
        eprintln!("lp: lp_client_create failed for {target}");
        return false;
    }
    lock(&CLIENTS)
        .get_or_insert_with(HashMap::new)
        .entry(target.to_string())
        .or_insert(ClientHandle(raw));
    true
}

/// For a module whose calls run on the Qt main thread (`concurrency` single, the default).
/// Clients are opened only on the thread that calls this: a worker opening one would wait
/// for the main thread, which may be waiting for that worker.
pub fn init(targets: &[&str]) {
    let _ = OWNER.set(std::thread::current().id());
    for t in targets {
        create_client(t);
    }
}

pub fn init_as(origin_name: &str, targets: &[&str]) {
    let trimmed = origin_name.trim();
    if !trimmed.is_empty() {
        let _ = ORIGIN.set(trimmed.to_owned());
    }
    init(targets);
}

/// `init` for a module whose metadata declares `"concurrency": "multi"`: its calls run on
/// worker threads, never on the Qt main thread, so a client may be opened from any thread.
/// `lp_client_create` (logos-protocol 0.9.0) builds a Qt-affine client on the main thread
/// and returns once it has.
pub fn init_concurrent(targets: &[&str]) {
    ANY_THREAD.store(true, Ordering::SeqCst);
    init(targets);
}

/// Combined `init_concurrent` + `init_as` for `"concurrency": "multi"` modules that identify
/// themselves on outbound `lp_client_create_from` calls.
pub fn init_concurrent_as(origin_name: &str, targets: &[&str]) {
    ANY_THREAD.store(true, Ordering::SeqCst);
    init_as(origin_name, targets);
}

fn on_owner_thread() -> bool {
    OWNER
        .get()
        .is_some_and(|id| *id == std::thread::current().id())
}

fn may_open_here() -> bool {
    ANY_THREAD.load(Ordering::SeqCst) || on_owner_thread()
}

pub fn ensure_client(target: &str) -> Result<(), String> {
    #[cfg(any(test, feature = "test-fake"))]
    if fake::installed() {
        return Ok(());
    }
    if cached_client(target).is_some() {
        return Ok(());
    }
    if !may_open_here() {
        return Err(format!(
            "cannot open lp client for {target} off the owner thread"
        ));
    }
    if create_client(target) {
        Ok(())
    } else {
        Err(format!(
            "lp_client_create failed for {target} (is the module loaded?)"
        ))
    }
}

fn cached_client(target: &str) -> Option<*mut ffi::LpClient> {
    lock(&CLIENTS).as_ref()?.get(target).map(|h| h.0)
}

fn client_ptr(target: &str) -> Option<*mut ffi::LpClient> {
    if let Some(client) = cached_client(target) {
        return Some(client);
    }
    if may_open_here() {
        create_client(target);
    }
    cached_client(target)
}

struct AsyncReply {
    tx: std::sync::mpsc::Sender<(bool, String)>,
}

extern "C" fn reply_trampoline(ok: c_int, json: *const c_char, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    // SAFETY: this trampoline is only passed to `lp_invoke_async` in `call_json`,
    // with `user_data` from `Box::into_raw(Box<AsyncReply>)`. The protocol calls it
    // exactly once per call that returned LP_OK and never for a refused one (which
    // `call_json` reclaims itself), and no client is ever destroyed, so this is the
    // only reclaim of a live box. `AsyncReply` holds only an `mpsc::Sender` (Send),
    // so dropping it on the protocol's thread is sound; if the caller already timed
    // out, only the `send` below fails.
    let reply = unsafe { Box::from_raw(user_data as *mut AsyncReply) };
    let raw = if json.is_null() {
        String::new()
    } else {
        // SAFETY: `json` is non-null (checked above) and, per `lp_result_cb`, a
        // NUL-terminated string valid for the duration of this callback; it is copied
        // out before the callback returns.
        unsafe { CStr::from_ptr(json) }
            .to_string_lossy()
            .into_owned()
    };
    let _ = reply.tx.send((ok != 0, raw));
}

fn err_message(raw: &str) -> String {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(String::from))
        .unwrap_or_else(|| raw.to_string())
}

fn parse_ok(raw: &str) -> Value {
    if raw.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
    }
}

pub enum CallError {
    Failed(String),
    Unanswered(String),
}

impl CallError {
    pub fn into_message(self) -> String {
        match self {
            CallError::Failed(m) | CallError::Unanswered(m) => m,
        }
    }
}

const NOT_RUN_CODES: [&str; 5] = [
    "invalid_arg",
    "invalid_args",
    "object_unavailable",
    "call_failed",
    "unauthorized",
];

fn kind_of(payload: &str) -> fn(String) -> CallError {
    let not_run = serde_json::from_str::<Value>(payload).is_ok_and(|v| {
        v.get("code")
            .and_then(Value::as_str)
            .is_some_and(|code| NOT_RUN_CODES.contains(&code))
    });
    if not_run {
        CallError::Failed
    } else {
        CallError::Unanswered
    }
}

pub fn call_json(
    target: &str,
    method: &str,
    args: &Value,
    timeout_ms: i32,
) -> Result<Value, String> {
    call_json_classified(target, method, args, timeout_ms).map_err(CallError::into_message)
}

pub fn call_json_classified(
    target: &str,
    method: &str,
    args: &Value,
    timeout_ms: i32,
) -> Result<Value, CallError> {
    #[cfg(any(test, feature = "test-fake"))]
    if let Some(r) = fake::intercept(target, method, args, timeout_ms) {
        return r.map_err(|payload| kind_of(&payload)(payload));
    }
    let client = client_ptr(target)
        .ok_or_else(|| CallError::Failed(format!("no lp client for {target}")))?;
    let (Ok(method_c), Ok(args_c)) = (CString::new(method), CString::new(args.to_string())) else {
        return Err(CallError::Failed(format!(
            "{method}: args not CString-safe"
        )));
    };

    if on_owner_thread() {
        let mut result_json: *mut c_char = std::ptr::null_mut();
        let mut error_json: *mut c_char = std::ptr::null_mut();
        // SAFETY: `client` is a CLIENTS handle, never destroyed; `method_c` and `args_c`
        // are NUL-terminated and outlive the call; both out-pointers point at locals
        // initialised to null, which the library may set to strings this function then
        // owns and frees below.
        let rc = unsafe {
            ffi::lp_invoke(
                client,
                method_c.as_ptr(),
                args_c.as_ptr(),
                timeout_ms,
                &mut result_json,
                &mut error_json,
            )
        };
        if rc != ffi::LP_OK {
            if error_json.is_null() {
                return Err(CallError::Unanswered(format!("{method}: lp error {rc}")));
            }
            // SAFETY: `error_json` is non-null, NUL-terminated and owned by this function
            // until the `lp_string_free` below; it is copied out first.
            let m = unsafe { CStr::from_ptr(error_json) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: `error_json` came from `lp_invoke`, is freed exactly once here and is
            // not read afterwards (`m` is an owned copy).
            unsafe { ffi::lp_string_free(error_json) };
            return Err(kind_of(&m)(m));
        }
        let raw = if result_json.is_null() {
            String::new()
        } else {
            // SAFETY: `result_json` is non-null, NUL-terminated and owned by this function
            // until the `lp_string_free` below; it is copied out first.
            let s = unsafe { CStr::from_ptr(result_json) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: `result_json` came from `lp_invoke`, is freed exactly once here and
            // is not read afterwards (`s` is an owned copy).
            unsafe { ffi::lp_string_free(result_json) };
            s
        };
        return Ok(parse_ok(&raw));
    }

    let (tx, rx) = std::sync::mpsc::channel::<(bool, String)>();
    let user_data = Box::into_raw(Box::new(AsyncReply { tx })) as *mut c_void;
    // SAFETY: `client` is a never-destroyed CLIENTS handle and `lp_invoke_async`
    // may be called from any thread; `method_c` and `args_c` are NUL-terminated and
    // outlive the call. On LP_OK `user_data` belongs to the protocol until
    // `reply_trampoline` reclaims it; otherwise it is still ours (see below).
    let rc = unsafe {
        ffi::lp_invoke_async(
            client,
            method_c.as_ptr(),
            args_c.as_ptr(),
            timeout_ms,
            reply_trampoline,
            user_data,
        )
    };
    if rc != ffi::LP_OK {
        // SAFETY: a return other than LP_OK means the call was refused before dispatch
        // and the callback is never invoked (logos_protocol.h, lp_invoke_async), so
        // `user_data` is still the box made above and nothing else frees it.
        drop(unsafe { Box::from_raw(user_data as *mut AsyncReply) });
        return Err(CallError::Failed(format!(
            "{method}: lp_invoke_async dispatch failed rc={rc}"
        )));
    }
    let wait = Duration::from_millis(timeout_ms as u64 + 10_000);
    let (ok, raw) = rx
        .recv_timeout(wait)
        .map_err(|_| CallError::Unanswered(format!("{method}: reply channel timed out")))?;
    if !ok {
        return Err(kind_of(&raw)(format!("{method}: {}", err_message(&raw))));
    }
    Ok(parse_ok(&raw))
}

pub fn call_libp2p(method: &str, args: &Value, timeout_ms: i32) -> Result<Value, String> {
    let v = call_json(LIBP2P_MODULE, method, args, timeout_ms)?;
    let mut env = match v {
        Value::String(s) if !s.is_empty() => {
            serde_json::from_str(&s).map_err(|e| format!("{method}: reply parse: {e}"))?
        }
        other => other,
    };
    if env.is_object() && env.get("success").is_some() {
        let ok = env.get("success").and_then(Value::as_bool).unwrap_or(true);
        if !ok {
            let e = env
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("libp2p call failed");
            return Err(format!("{method}: {e}"));
        }
        return Ok(env.get_mut("value").map(Value::take).unwrap_or(Value::Null));
    }
    Ok(env)
}

pub type NodeCall = fn(&str, &Value, i32) -> Result<Value, String>;

static NODE: OnceLock<NodeCall> = OnceLock::new();

pub fn set_node(call: NodeCall) {
    let _ = NODE.set(call);
}

#[cfg(any(test, feature = "test-fake"))]
pub fn call_node(method: &str, args: &Value, timeout_ms: i32) -> Result<Value, String> {
    let _ = NODE.get();
    call_libp2p(method, args, timeout_ms)
}

#[cfg(not(any(test, feature = "test-fake")))]
pub fn call_node(method: &str, args: &Value, timeout_ms: i32) -> Result<Value, String> {
    match NODE.get() {
        Some(call) => call(method, args, timeout_ms),
        None => Err(format!("{method}: this module runs no libp2p node")),
    }
}

pub fn call_module_json(
    target: &str,
    method: &str,
    args: &Value,
    timeout_ms: i32,
) -> Result<Value, String> {
    call_module_json_classified(target, method, args, timeout_ms).map_err(CallError::into_message)
}

pub fn call_module_json_classified(
    target: &str,
    method: &str,
    args: &Value,
    timeout_ms: i32,
) -> Result<Value, CallError> {
    let v = call_json_classified(target, method, args, timeout_ms)?;
    match v {
        Value::String(s) if !s.is_empty() => serde_json::from_str(&s)
            .map_err(|e| CallError::Failed(format!("{method}: reply parse: {e}"))),
        Value::String(_) => Err(CallError::Failed(format!("{method}: empty reply"))),
        other => Ok(other),
    }
}

pub const PEER_DIRECTION_OUTBOUND: i64 = 1;
const PEERS_TIMEOUT_MS: i32 = 10_000;

fn outbound_peers_through(call: NodeCall, timeout_ms: i32) -> Result<usize, String> {
    let v = call(
        "connectedPeers",
        &serde_json::json!([PEER_DIRECTION_OUTBOUND]),
        timeout_ms,
    )?;
    v.as_array()
        .map(Vec::len)
        .ok_or_else(|| format!("connectedPeers: not a peer list: {v}"))
}

pub fn outbound_peers() -> Result<usize, String> {
    outbound_peers_through(call_libp2p, PEERS_TIMEOUT_MS)
}

pub fn node_outbound_peers() -> Result<usize, String> {
    outbound_peers_through(call_node, PEERS_TIMEOUT_MS)
}

/// `node_outbound_peers`, waiting at most `timeout_ms` instead of its own 10 s.
pub fn node_outbound_peers_within(timeout_ms: i32) -> Result<usize, String> {
    outbound_peers_through(call_node, timeout_ms.min(PEERS_TIMEOUT_MS))
}

pub fn now_s() -> u64 {
    now_ms() / 1000
}

pub fn now_ms() -> u64 {
    #[cfg(any(test, feature = "test-fake"))]
    if let Some(t) = fake::now_ms() {
        return t;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn sleep_s(s: u64) {
    sleep_ms(s.saturating_mul(1000));
}

pub fn sleep_ms(ms: u64) {
    #[cfg(any(test, feature = "test-fake"))]
    if fake::advance_ms(ms) {
        return;
    }
    std::thread::sleep(Duration::from_millis(ms));
}

#[cfg(not(any(test, feature = "test-fake")))]
#[derive(Clone, Copy, Default)]
pub struct TestContext;

#[cfg(not(any(test, feature = "test-fake")))]
impl TestContext {
    pub fn capture() -> Self {
        Self
    }

    pub fn enter(&self) -> TestContextGuard {
        TestContextGuard
    }
}

#[cfg(not(any(test, feature = "test-fake")))]
pub struct TestContextGuard;

#[cfg(any(test, feature = "test-fake"))]
pub use fake::{TestContext, TestContextGuard};

#[cfg(any(test, feature = "test-fake"))]
pub mod fake {
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};

    use serde_json::Value;

    pub type Handler = Box<dyn Fn(&str, &str, &Value) -> Result<Value, String> + Send>;
    pub type SyncHandler = Arc<dyn Fn(&str, &str, &Value) -> Result<Value, String> + Send + Sync>;

    pub const START_S: u64 = 1_700_000_000;

    #[derive(Clone)]
    enum StoredHandler {
        Exclusive(Arc<Mutex<Option<Handler>>>),
        Shared(SyncHandler),
    }

    struct State {
        handler: StoredHandler,
        calls: Vec<(String, Value)>,
        // The wait each call of `calls` was given, in ms.
        timeouts: Vec<i32>,
        now_ms: u64,
    }

    thread_local! {
        static FAKE: RefCell<Option<Arc<Mutex<State>>>> = const { RefCell::new(None) };
    }

    #[derive(Clone, Default)]
    pub struct TestContext(Option<Arc<Mutex<State>>>);

    pub struct TestContextGuard(Option<Arc<Mutex<State>>>);

    impl Drop for TestContextGuard {
        fn drop(&mut self) {
            let prev = self.0.take();
            FAKE.with(|f| *f.borrow_mut() = prev);
        }
    }

    impl TestContext {
        pub fn capture() -> Self {
            Self(FAKE.with(|f| f.borrow().as_ref().map(Arc::clone)))
        }

        pub fn enter(&self) -> TestContextGuard {
            let prev = FAKE
                .with(|f| std::mem::replace(&mut *f.borrow_mut(), self.0.as_ref().map(Arc::clone)));
            TestContextGuard(prev)
        }
    }

    fn lock_state(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn install(handler: Handler) {
        let state = Arc::new(Mutex::new(State {
            handler: StoredHandler::Exclusive(Arc::new(Mutex::new(Some(handler)))),
            calls: Vec::new(),
            timeouts: Vec::new(),
            now_ms: START_S * 1000,
        }));
        FAKE.with(|f| *f.borrow_mut() = Some(state));
    }

    pub fn install_sync<F>(handler: F)
    where
        F: Fn(&str, &str, &Value) -> Result<Value, String> + Send + Sync + 'static,
    {
        let state = Arc::new(Mutex::new(State {
            handler: StoredHandler::Shared(Arc::new(handler)),
            calls: Vec::new(),
            timeouts: Vec::new(),
            now_ms: START_S * 1000,
        }));
        FAKE.with(|f| *f.borrow_mut() = Some(state));
    }

    pub fn clear() {
        FAKE.with(|f| *f.borrow_mut() = None);
    }

    pub fn calls() -> Vec<(String, Value)> {
        FAKE.with(|f| {
            f.borrow()
                .as_ref()
                .map(|s| lock_state(s).calls.clone())
                .unwrap_or_default()
        })
    }

    pub fn methods() -> Vec<String> {
        calls().into_iter().map(|(m, _)| m).collect()
    }

    /// The wait each call of `calls` was given, in ms. A handler reads its own call's as the
    /// last one.
    pub fn timeouts() -> Vec<i32> {
        FAKE.with(|f| {
            f.borrow()
                .as_ref()
                .map(|s| lock_state(s).timeouts.clone())
                .unwrap_or_default()
        })
    }

    pub(super) fn installed() -> bool {
        FAKE.with(|f| f.borrow().is_some())
    }

    pub(super) fn now_ms() -> Option<u64> {
        FAKE.with(|f| f.borrow().as_ref().map(|s| lock_state(s).now_ms))
    }

    pub fn advance(s: u64) -> bool {
        advance_ms(s.saturating_mul(1000))
    }

    pub fn advance_ms(ms: u64) -> bool {
        FAKE.with(|f| match f.borrow().as_ref() {
            Some(st) => {
                lock_state(st).now_ms += ms;
                true
            }
            None => false,
        })
    }

    pub(super) fn intercept(
        target: &str,
        method: &str,
        args: &Value,
        timeout_ms: i32,
    ) -> Option<Result<Value, String>> {
        let handler = FAKE.with(|f| {
            let g = f.borrow();
            let st = g.as_ref()?;
            let mut locked = lock_state(st);
            let taken = match &locked.handler {
                StoredHandler::Exclusive(slot) => {
                    let h = slot.lock().unwrap_or_else(|e| e.into_inner()).take()?;
                    TakenHandler::Exclusive(Arc::clone(slot), h)
                }
                StoredHandler::Shared(h) => TakenHandler::Shared(Arc::clone(h)),
            };
            locked.calls.push((method.to_string(), args.clone()));
            locked.timeouts.push(timeout_ms);
            Some(taken)
        })?;
        let r = match handler {
            TakenHandler::Exclusive(slot, h) => {
                let res = h(target, method, args);
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
                res
            }
            TakenHandler::Shared(h) => h(target, method, args),
        };
        Some(r)
    }

    enum TakenHandler {
        Exclusive(Arc<Mutex<Option<Handler>>>, Handler),
        Shared(SyncHandler),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_failed(e: &CallError) -> bool {
        matches!(e, CallError::Failed(_))
    }

    // The only test that sets ANY_THREAD: the flag is process-wide.
    #[test]
    fn a_concurrent_module_opens_clients_from_any_thread() {
        let from_worker = || {
            std::thread::spawn(|| ensure_client("auth_module"))
                .join()
                .unwrap()
                .unwrap_err()
        };
        let before = from_worker();
        assert!(before.contains("off the owner thread"), "{before}");

        init_concurrent(&[]);
        let after = from_worker();
        assert!(
            after.starts_with("lp_client_create failed for auth_module"),
            "{after}"
        );
    }

    #[test]
    fn kind_of_classifies_error_payloads() {
        let coded = |code: &str| format!(r#"{{"code":"{code}","message":"m","origin":"o"}}"#);

        for code in NOT_RUN_CODES {
            let e = kind_of(&coded(code))("x".to_string());
            assert!(is_failed(&e), "{code} must classify as Failed");
        }

        let unanswered = [
            coded("timeout"),
            coded("transport_error"),
            coded("some_future_code"),
            r#"{"message":"m","origin":"o"}"#.to_string(),
            r#"{"code":7,"message":"m"}"#.to_string(),
            "invalid_args".to_string(),
            "not json at all".to_string(),
            String::new(),
        ];
        for payload in &unanswered {
            let e = kind_of(payload)("x".to_string());
            assert!(!is_failed(&e), "{payload:?} must classify as Unanswered");
        }

        let method = "do_it";
        let raw = coded("invalid_args");
        let e = kind_of(&raw)(format!("{method}: {}", err_message(&raw)));
        assert!(is_failed(&e));
        assert_eq!(e.into_message(), "do_it: m");

        let raw = coded("timeout");
        let e = kind_of(&raw)(format!("{method}: {}", err_message(&raw)));
        assert!(!is_failed(&e));
        assert_eq!(e.into_message(), "do_it: m");

        let reformatted = format!("{method}: {}", err_message(&coded("invalid_args")));
        assert!(!is_failed(&kind_of(&reformatted)("x".to_string())));
    }

    #[test]
    fn init_as_records_module_origin() {
        init_as("membership_allocation_module", &[]);
        assert_eq!(origin(), "membership_allocation_module");
        // Subsequent init_as calls preserve the first-set origin.
        init_as("other_module", &[]);
        assert_eq!(origin(), "membership_allocation_module");
    }

    #[test]
    fn reentrant_fake_handler_falls_through_without_deadlocking() {
        fake::install(Box::new(|_, method, _| {
            if method == "outer" {
                let inner = call_libp2p("inner", &serde_json::json!([]), 1_000);
                assert!(inner.is_err());
                Ok(serde_json::json!("done"))
            } else {
                Ok(serde_json::json!("unexpected"))
            }
        }));
        assert_eq!(
            call_json("m", "outer", &serde_json::json!([]), 1_000).unwrap(),
            serde_json::json!("done")
        );
        assert_eq!(fake::methods(), ["outer"]);
        fake::clear();
    }
}
