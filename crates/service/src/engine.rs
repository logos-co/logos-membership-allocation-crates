use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use auth_vector::{AuthType, Verdict, VerifyRegistry, VerifyRequest, VerifyRequestRef};
use paymaster_lp as lp;
use paymaster_wire::envelope::{SponsorRequest, SponsorResponse, Status};
use paymaster_wire::service_data;
use serde_json::{json, Value};

use crate::advert::{served_pairs, AdBoard, AdSpec, Advertiser};
use crate::live::{advertise_args, go_live, worker_loop, ServeState};
use crate::lock;
use crate::nullifiers::NullifierStore;

const AUTH_VERIFY_TIMEOUT_MS: i32 = 30_000;
const MAX_IN_FLIGHT_STREAMS: usize = 32;
pub const DEFAULT_CONFIRM_BUDGET_S: u64 = 150;
pub const DEFAULT_MAX_EXEC_QUEUE: usize = 4;

#[derive(Debug)]
pub enum ExecError {
    NotSubmitted { message: String, retryable: bool },
    Unconfirmed { message: String, retryable: bool },
}

impl ExecError {
    pub fn permanent_not_submitted(message: impl Into<String>) -> Self {
        Self::NotSubmitted {
            message: message.into(),
            retryable: false,
        }
    }

    pub fn transient_not_submitted(message: impl Into<String>) -> Self {
        Self::NotSubmitted {
            message: message.into(),
            retryable: true,
        }
    }

    pub fn unconfirmed(message: impl Into<String>) -> Self {
        Self::Unconfirmed {
            message: message.into(),
            retryable: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Decode,
    Invalid,
    Unconfigured,
    ScopeNotServed,
    AuthTypeNotServed,
    AuthRejected,
    Verifier,
    CredentialUsed,
    Store,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Decode => "decode",
            Refusal::Invalid => "invalid",
            Refusal::Unconfigured => "unconfigured",
            Refusal::ScopeNotServed => "scope_not_served",
            Refusal::AuthTypeNotServed => "auth_type_not_served",
            Refusal::AuthRejected => "auth_rejected",
            Refusal::Verifier => "verifier",
            Refusal::CredentialUsed => "credential_used",
            Refusal::Store => "store",
        }
    }
}
pub struct Spend {
    pub uses: u32,
    pub tie: Option<String>,
}

impl Spend {
    pub fn once() -> Self {
        Spend { uses: 1, tie: None }
    }
}

const USE_MARK: char = '#';
const TIE_MARK: char = '@';

struct ReservedSpend {
    use_key: String,
    base: String,
    uses: u32,
    tie_key: Option<String>,
}

fn inspect_spend(
    store: &NullifierStore,
    base: &str,
    uses: u32,
    tie_prefix: &str,
) -> (u32, Option<String>, Option<String>) {
    let mut used = 0u32;
    let mut free = None;
    for k in 0..uses {
        let key = use_key(base, k);
        if store.is_spent(&key) {
            used += 1;
        } else if free.is_none() {
            free = Some(key.into_owned());
        }
    }
    let tied = store.suffix_of(tie_prefix).map(str::to_owned);
    (used, free, tied)
}

fn use_key(base: &str, k: u32) -> Cow<'_, str> {
    if k == 0 {
        Cow::Borrowed(base)
    } else {
        Cow::Owned(format!("{base}{USE_MARK}{k}"))
    }
}

pub struct Denial {
    pub code: Refusal,
    pub message: String,
}

impl Denial {
    pub fn scope(message: String) -> Self {
        Denial {
            code: Refusal::ScopeNotServed,
            message,
        }
    }

    pub fn invalid(message: String) -> Self {
        Denial {
            code: Refusal::Invalid,
            message,
        }
    }
}

pub struct Configured<C> {
    pub cfg: C,
    pub scopes: Vec<String>,
    pub reply: Value,
}

pub trait Service: Send + Sync + 'static {
    type Cfg: Send + Sync + 'static;
    type Body;
    type Job;
    type Grant;

    const NAME: &'static str;
    const CODEC: &'static str;
    const DOMAIN: &'static str;
    const ACTION_KIND: &'static str;
    const MAX_REQUEST_BYTES: u64 = 4096;

    fn configure(&self, args: &Value) -> Result<Configured<Self::Cfg>, String>;
    fn parse(&self, action: &[u8]) -> Result<Self::Body, String>;
    fn precheck(&self, body: &Self::Body) -> Result<(), String>;
    fn admit(
        &self,
        cfg: &Self::Cfg,
        scope: Option<&str>,
        body: &Self::Body,
    ) -> Result<Self::Job, Denial>;
    fn scope<'a>(&self, job: &'a Self::Job) -> &'a str;
    fn spend(&self, _cfg: &Self::Cfg, _body: &Self::Body, _job: &Self::Job) -> Spend {
        Spend::once()
    }
    fn settled(&self, cfg: &Self::Cfg, body: &Self::Body, job: &Self::Job) -> Option<Self::Grant>;
    fn execute(
        &self,
        cfg: &Self::Cfg,
        body: &Self::Body,
        job: &Self::Job,
        confirm_budget_s: u64,
    ) -> Result<Self::Grant, ExecError>;
    fn encode_grant(&self, grant: &Self::Grant) -> Vec<u8>;
}

struct Served<C> {
    service: C,
    confirm_budget_s: u64,
    max_exec_queue: usize,
    auth_verifiers: HashMap<String, (Option<String>, Option<Value>)>,
}

pub struct Engine<S: Service> {
    service: S,
    vectors: VerifyRegistry,
    served: Mutex<Option<Arc<Served<S::Cfg>>>>,
    nullifiers: Mutex<NullifierStore>,
    executing: Mutex<()>,
    exec_queued: AtomicUsize,
    ads: AdBoard,
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn try_claim_slot(counter: &AtomicUsize, limit: usize) -> Option<InFlightGuard<'_>> {
    let mut cur = counter.load(Ordering::SeqCst);
    loop {
        if cur >= limit {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Some(InFlightGuard(counter)),
            Err(observed) => cur = observed,
        }
    }
}

enum Outcome<G> {
    Granted(G),
    Refused(Refusal, String),
    NotSubmitted { message: String, retryable: bool },
    Unconfirmed { message: String, retryable: bool },
}

fn ask_verifier(module: &str, req: &VerifyRequestRef<'_>) -> Result<Verdict, String> {
    let verify_json = serde_json::to_string(req).map_err(|e| format!("verify request: {e}"))?;
    let reply = lp::call_module_json(
        module,
        auth_vector::VERIFY_METHOD,
        &json!([verify_json]),
        AUTH_VERIFY_TIMEOUT_MS,
    )?;
    auth_vector::parse_verdict(&reply)
}

impl<S: Service> Engine<S> {
    pub fn new(service: S) -> Self {
        Self::with_vectors(service, VerifyRegistry::new())
    }

    pub fn with_vectors(service: S, vectors: VerifyRegistry) -> Self {
        Engine {
            service,
            vectors,
            served: Mutex::new(None),
            nullifiers: Mutex::default(),
            executing: Mutex::new(()),
            exec_queued: AtomicUsize::new(0),
            ads: AdBoard::default(),
        }
    }

    pub fn service(&self) -> &S {
        &self.service
    }

    pub fn serve(
        self: &Arc<Self>,
        state: &mut ServeState,
        args_json: &str,
    ) -> Result<Value, String> {
        let mut a: Value =
            serde_json::from_str(args_json).map_err(|e| format!("serve args: {e}"))?;
        let Configured {
            cfg,
            scopes,
            mut reply,
        } = self.service.configure(&a)?;
        let confirm_budget_s = match a.get("confirmBudgetSec") {
            None | Some(Value::Null) => DEFAULT_CONFIRM_BUDGET_S,
            Some(v) => v
                .as_u64()
                .filter(|s| *s >= 1)
                .ok_or("confirmBudgetSec must be a positive integer (seconds)")?,
        };
        let max_exec_queue = match a.get("maxQueueDepth") {
            None | Some(Value::Null) => DEFAULT_MAX_EXEC_QUEUE,
            Some(v) => v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n >= 1 && *n <= MAX_IN_FLIGHT_STREAMS)
                .ok_or_else(|| {
                    format!(
                        "maxQueueDepth must be an integer between 1 and {MAX_IN_FLIGHT_STREAMS}"
                    )
                })?,
        };
        let (advertise_wanted, advertise_addrs) = advertise_args(&a)?;

        let mut auth_verifiers: HashMap<String, (Option<String>, Option<Value>)> = HashMap::new();
        match a.get_mut("authVerifiers").map(Value::take) {
            None | Some(Value::Null) => {}
            Some(Value::Object(map)) => {
                for (atype, mut v) in map {
                    if !v.is_object() {
                        return Err(format!(
                            "authVerifiers['{atype}'] must be an object of {{module?, config?}}"
                        ));
                    }
                    let config = v.get_mut("config").map(Value::take);
                    let module = match v.get_mut("module").map(Value::take) {
                        None | Some(Value::Null) => {
                            let (scheme, authoriser) = AuthType::parse(&atype)
                                .and_then(|t| self.vectors.resolve(&t))
                                .map_err(|e| {
                                    format!("authVerifiers['{atype}'] needs a module: {e}")
                                })?;
                            scheme
                                .config(config.as_ref())
                                .and_then(|_| authoriser.config(scheme, config.as_ref()))
                                .map_err(|e| format!("authVerifiers['{atype}']: {e}"))?;
                            None
                        }
                        Some(Value::String(m)) if !m.is_empty() => {
                            lp::ensure_client(&m)
                                .map_err(|e| format!("authVerifiers['{atype}']: {e}"))?;
                            Some(m)
                        }
                        Some(_) => {
                            return Err(format!(
                                "authVerifiers['{atype}']: module must be a non-empty string"
                            ))
                        }
                    };
                    auth_verifiers.insert(atype, (module, config));
                }
            }
            Some(_) => {
                return Err("authVerifiers must be an object of {type: {module?, config?}}".into())
            }
        }

        let data = match advertise_wanted {
            Some(false) => None,
            _ => Some(service_data(&served_pairs(&scopes, &auth_verifiers))?),
        };

        let nullifiers_path = a
            .get("consumedNullifiersPath")
            .and_then(Value::as_str)
            .unwrap_or("");
        lock(&self.nullifiers)
            .open(nullifiers_path)
            .map_err(|e| format!("nullifier store: {e}"))?;
        *lock(&self.served) = Some(Arc::new(Served {
            service: cfg,
            confirm_budget_s,
            max_exec_queue,
            auth_verifiers,
        }));

        reply["mounted"] = json!(true);
        reply["advertised"] = json!(false);
        if let Some(data) = &data {
            reply["serviceId"] = json!(S::CODEC);
            reply["serviceData"] = json!(data);
        }
        let wanted = data.map(|data| AdSpec {
            data,
            addrs: advertise_addrs,
        });
        if let Some(advertiser) = go_live(
            state,
            &self.ads,
            S::CODEC,
            wanted,
            advertise_wanted,
            &mut reply,
        )? {
            let engine = Arc::clone(self);
            std::thread::spawn(move || engine.worker_loop(advertiser));
        }
        Ok(reply)
    }

    fn worker_loop(self: Arc<Self>, advertiser: Advertiser) {
        let engine = Arc::clone(&self);
        let handler: crate::live::Handler =
            Arc::new(move |req, peer_id| engine.handle_request(req, peer_id));
        worker_loop(
            S::NAME,
            S::CODEC,
            S::MAX_REQUEST_BYTES,
            &self.ads,
            advertiser,
            &handler,
        );
    }

    fn release(&self, reserved: Option<&ReservedSpend>) -> String {
        let Some(reserved) = reserved else {
            return String::new();
        };
        let mut store = lock(&self.nullifiers);
        let mut note = String::new();
        if let Err(e) = store.release(&reserved.use_key) {
            note = format!("; nullifier store: {e}");
        }
        if let Some(tie_key) = &reserved.tie_key {
            let any_use_spent =
                (0..reserved.uses).any(|k| store.is_spent(&use_key(&reserved.base, k)));
            if !any_use_spent && store.is_spent(tie_key) {
                if let Err(e) = store.release(tie_key) {
                    note = format!("; nullifier store: {e}");
                }
            }
        }
        note
    }

    pub fn handle_request(&self, buf: &[u8], peer_id: Option<&str>) -> Vec<u8> {
        let (request_id, outcome) = match SponsorRequest::decode(buf) {
            Ok(req) => {
                let outcome = self.decide(&req, peer_id);
                (req.request_id, outcome)
            }
            Err(e) => (
                String::new(),
                Outcome::Refused(Refusal::Decode, format!("decode error: {e}")),
            ),
        };
        let (status, message, result, code, retryable) = match outcome {
            Outcome::Granted(grant) => (
                Status::Granted,
                None,
                Some(self.service.encode_grant(&grant)),
                None,
                None,
            ),
            Outcome::Refused(code, message) => (
                Status::Refused,
                Some(message),
                None,
                Some(code.code()),
                Some(false),
            ),
            Outcome::NotSubmitted { message, retryable } => (
                Status::NotSubmitted,
                Some(message),
                None,
                None,
                Some(retryable),
            ),
            Outcome::Unconfirmed { message, retryable } => (
                Status::Unconfirmed,
                Some(message),
                None,
                None,
                Some(retryable),
            ),
        };
        SponsorResponse {
            request_id,
            status,
            message,
            result,
            code: code.map(str::to_owned),
            retryable,
        }
        .encode()
    }

    fn decide(&self, req: &SponsorRequest, peer_id: Option<&str>) -> Outcome<S::Grant> {
        use Outcome::Refused;
        if req.action_kind != S::ACTION_KIND {
            return Refused(
                Refusal::ScopeNotServed,
                format!("action kind not served: {}", req.action_kind),
            );
        }
        let body = match self.service.parse(&req.action) {
            Ok(b) => b,
            Err(why) => return Refused(Refusal::Invalid, why),
        };
        if let Err(why) = self.service.precheck(&body) {
            return Refused(Refusal::Invalid, why);
        }

        let Some(served) = lock(&self.served).as_ref().map(Arc::clone) else {
            return Refused(Refusal::Unconfigured, "service not configured".to_owned());
        };
        let cfg = &served.service;

        let job = match self.service.admit(cfg, req.scope.as_deref(), &body) {
            Ok(j) => j,
            Err(d) => return Refused(d.code, d.message),
        };

        let auth_type = String::from_utf8_lossy(&req.authentication_type);
        let mut reserved_spend: Option<ReservedSpend> = None;
        let mut _queue_slot: Option<InFlightGuard<'_>> = None;

        if !served.auth_verifiers.is_empty() {
            let Some((module, verifier_config)) = served.auth_verifiers.get(auth_type.as_ref())
            else {
                return Refused(
                    Refusal::AuthTypeNotServed,
                    format!("unsupported authentication_type: '{auth_type}'"),
                );
            };
            let verifier = || match module {
                Some(module) => format!("auth verifier {module}"),
                None => format!("auth vector {auth_type}"),
            };
            let payload_hex = hex::encode(&req.authentication_payload);
            let action_hex = hex::encode(req.action_digest());
            let verdict = match module {
                Some(module) => ask_verifier(
                    module,
                    &VerifyRequestRef {
                        auth_type: &auth_type,
                        payload_hex: &payload_hex,
                        domain: S::DOMAIN,
                        action_hex: &action_hex,
                        config: verifier_config.as_ref(),
                        peer_id,
                    },
                ),
                None => auth_vector::verify_flow(
                    &self.vectors,
                    &VerifyRequest {
                        auth_type: auth_type.to_string(),
                        payload_hex,
                        domain: S::DOMAIN.to_owned(),
                        action_hex,
                        config: verifier_config.clone(),
                        peer_id: peer_id.map(str::to_owned),
                    },
                ),
            };
            let verdict = match verdict {
                Ok(v) => v,
                Err(e) => return Refused(Refusal::Verifier, format!("{}: {e}", verifier())),
            };
            if !verdict.ok {
                let reason = verdict
                    .reason
                    .unwrap_or_else(|| "verifier rejected the request".to_owned());
                return Refused(Refusal::AuthRejected, reason);
            }
            if let Some(nul) = verdict.nullifier {
                let nul = nul.trim().to_lowercase();
                if nul.is_empty()
                    || nul.chars().any(|c| {
                        c.is_whitespace() || c.is_control() || c == USE_MARK || c == TIE_MARK
                    })
                {
                    return Refused(
                        Refusal::Verifier,
                        format!("{}: malformed nullifier", verifier()),
                    );
                }
                let base =
                    auth_vector::namespaced_nullifier(self.service.scope(&job), &auth_type, &nul);
                let spend = self.service.spend(cfg, &body, &job);
                let uses = spend.uses.max(1);
                let tie_prefix = format!("{base}{TIE_MARK}");
                let (used, free, tied) = {
                    let store = lock(&self.nullifiers);
                    inspect_spend(&store, &base, uses, &tie_prefix)
                };
                if let (Some(want), Some(tied)) = (&spend.tie, &tied) {
                    if tied != want {
                        return Refused(
                            Refusal::CredentialUsed,
                            format!("credential already used for {tied}: {base}"),
                        );
                    }
                }
                if used > 0 {
                    if let Some(grant) = self.service.settled(cfg, &body, &job) {
                        return Outcome::Granted(grant);
                    }
                }
                if free.is_none() {
                    return Refused(
                        Refusal::CredentialUsed,
                        format!("credential already used: {base}"),
                    );
                }
                let Some(slot) = try_claim_slot(&self.exec_queued, served.max_exec_queue) else {
                    return Outcome::NotSubmitted {
                        message: format!(
                            "allocator busy: execution queue full ({} in flight); try again later",
                            served.max_exec_queue
                        ),
                        retryable: true,
                    };
                };
                _queue_slot = Some(slot);
                let reserve_outcome: Result<ReservedSpend, Outcome<S::Grant>> = {
                    let mut store = lock(&self.nullifiers);
                    let (_used, current_free, current_tied) =
                        inspect_spend(&store, &base, uses, &tie_prefix);
                    if let (Some(want), Some(tied)) = (&spend.tie, &current_tied) {
                        if tied != want {
                            Err(Refused(
                                Refusal::CredentialUsed,
                                format!("credential already used for {tied}: {base}"),
                            ))
                        } else {
                            Ok(())
                        }
                    } else {
                        Ok(())
                    }
                    .and_then(|()| {
                        let key = current_free.ok_or_else(|| {
                            Refused(
                                Refusal::CredentialUsed,
                                format!("credential already used: {base}"),
                            )
                        })?;
                        let full_tie_key = spend.tie.map(|want| format!("{tie_prefix}{want}"));
                        let need_tie_write = full_tie_key.is_some() && current_tied.is_none();
                        match store.reserve(&key) {
                            Ok(true) => {}
                            Ok(false) => {
                                return Err(Refused(
                                    Refusal::CredentialUsed,
                                    format!("credential already used: {base}"),
                                ));
                            }
                            Err(e) => {
                                return Err(Refused(
                                    Refusal::Store,
                                    format!("nullifier store: {e}"),
                                ));
                            }
                        }
                        if need_tie_write {
                            if let Some(tie_key) = &full_tie_key {
                                let tie_err = match store.reserve(tie_key) {
                                    Ok(true) => None,
                                    Ok(false) => Some(Refused(
                                        Refusal::CredentialUsed,
                                        format!("credential already used: {base}"),
                                    )),
                                    Err(e) => Some(Refused(
                                        Refusal::Store,
                                        format!("nullifier store: {e}"),
                                    )),
                                };
                                if let Some(refusal) = tie_err {
                                    let _ = store.release(&key);
                                    return Err(refusal);
                                }
                            }
                        }
                        Ok(ReservedSpend {
                            use_key: key,
                            base,
                            uses,
                            tie_key: full_tie_key,
                        })
                    })
                };
                match reserve_outcome {
                    Ok(r) => reserved_spend = Some(r),
                    Err(refusal) => return refusal,
                }
            }
        }

        if _queue_slot.is_none() {
            let Some(slot) = try_claim_slot(&self.exec_queued, served.max_exec_queue) else {
                return Outcome::NotSubmitted {
                    message: format!(
                        "allocator busy: execution queue full ({} in flight); try again later",
                        served.max_exec_queue
                    ),
                    retryable: true,
                };
            };
            _queue_slot = Some(slot);
        }

        let exec_result = {
            let _exec = lock(&self.executing);
            self.service
                .execute(cfg, &body, &job, served.confirm_budget_s)
        };
        match exec_result {
            Ok(grant) => Outcome::Granted(grant),
            Err(ExecError::NotSubmitted {
                message: why,
                retryable,
            }) => {
                let store_note = self.release(reserved_spend.as_ref());
                Outcome::NotSubmitted {
                    message: format!("{why}{store_note}"),
                    retryable,
                }
            }
            Err(ExecError::Unconfirmed { message, retryable }) => {
                Outcome::Unconfirmed { message, retryable }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::advert::tests::{ad_calls, libp2p_refusing, placed, scripted_libp2p, spec};

    const SCOPE: &str = "s1";

    struct Toy;

    impl Service for Toy {
        type Cfg = String;
        type Body = String;
        type Job = String;
        type Grant = Value;

        const NAME: &'static str = "toy";
        const CODEC: &'static str = "/test/toy/1.0.0";
        const DOMAIN: &'static str = "toy";
        const ACTION_KIND: &'static str = "toy/do";

        fn configure(&self, args: &Value) -> Result<Configured<String>, String> {
            let scope = args
                .get("scope")
                .and_then(Value::as_str)
                .ok_or("missing scope")?;
            Ok(Configured {
                cfg: scope.to_string(),
                scopes: vec![scope.to_string()],
                reply: json!({ "scopes": [scope] }),
            })
        }

        fn parse(&self, action: &[u8]) -> Result<String, String> {
            String::from_utf8(action.to_vec()).map_err(|e| format!("action: {e}"))
        }

        fn precheck(&self, what: &String) -> Result<(), String> {
            if what.is_empty() {
                return Err("nothing asked".into());
            }
            Ok(())
        }

        fn admit(&self, cfg: &String, scope: Option<&str>, _: &String) -> Result<String, Denial> {
            if scope.is_some_and(|s| s != cfg) {
                return Err(Denial::scope("scope not served".into()));
            }
            Ok(cfg.to_owned())
        }

        fn scope<'a>(&self, job: &'a String) -> &'a str {
            job
        }

        fn spend(&self, _: &String, what: &String, _: &String) -> Spend {
            match what.strip_prefix("acct:") {
                Some(account) => Spend {
                    uses: 3,
                    tie: Some(account.split('/').next().unwrap_or("").to_string()),
                },
                None => Spend::once(),
            }
        }

        fn settled(&self, _: &String, what: &String, _: &String) -> Option<Value> {
            (what == "done-before").then(|| json!("settled"))
        }

        fn execute(
            &self,
            _: &String,
            what: &String,
            _: &String,
            confirm_budget_s: u64,
        ) -> Result<Value, ExecError> {
            let reply = lp::call_module_json_classified(
                "toy_chain",
                "submit",
                &json!([what, confirm_budget_s]),
                1_000,
            )
            .map_err(|e| ExecError::unconfirmed(e.into_message()))?;
            match reply.get("error").and_then(Value::as_str) {
                Some(why) => Err(ExecError::permanent_not_submitted(why)),
                None => Ok(reply),
            }
        }

        fn encode_grant(&self, grant: &Value) -> Vec<u8> {
            grant.to_string().into_bytes()
        }
    }

    fn request(id: &str, auth_type: &str, what: &str) -> SponsorRequest {
        SponsorRequest {
            request_id: id.into(),
            authentication_type: auth_type.as_bytes().to_vec(),
            authentication_payload: Vec::new(),
            action_kind: Toy::ACTION_KIND.into(),
            action: what.as_bytes().to_vec(),
            scope: None,
        }
    }

    fn engine() -> Arc<Engine<Toy>> {
        Arc::new(Engine::new(Toy))
    }

    fn serve(e: &Arc<Engine<Toy>>, args: &Value) -> Result<Value, String> {
        e.serve(&mut ServeState::default(), &args.to_string())
    }

    fn send(e: &Engine<Toy>, req: &SponsorRequest) -> SponsorResponse {
        SponsorResponse::decode(&e.handle_request(&req.encode(), Some("peer"))).unwrap()
    }

    fn ask(e: &Engine<Toy>, id: &str, auth_type: &str, what: &str) -> SponsorResponse {
        send(e, &request(id, auth_type, what))
    }

    fn grant(resp: &SponsorResponse) -> Value {
        assert_eq!(resp.status, Status::Granted, "{resp:?}");
        serde_json::from_slice(resp.result.as_deref().unwrap()).unwrap()
    }

    fn refusal(resp: &SponsorResponse) -> (&str, &str) {
        assert_eq!(resp.status, Status::Refused, "{resp:?}");
        assert_eq!(resp.result, None);
        (
            resp.code.as_deref().unwrap_or(""),
            resp.message.as_deref().unwrap_or(""),
        )
    }

    fn tmp(name: &str) -> String {
        let p =
            std::env::temp_dir().join(format!("paymaster-engine-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_file(&p);
        p.to_string_lossy().into_owned()
    }

    fn vector_engine(store: &str) -> Arc<Engine<Toy>> {
        let e = engine();
        let args = json!({
            "scope": SCOPE,
            "advertise": false,
            "consumedNullifiersPath": store,
            "authVerifiers": { "t": { "module": "verifier_module", "config": { "k": 1 } } },
        });
        assert_eq!(
            serve(&e, &args).unwrap_err(),
            "mountProtocol: refused in test"
        );
        e
    }

    #[test]
    fn advertise_addrs_place_a_record_signed_for_them() {
        let addrs = ["/ip4/203.0.113.7/tcp/4001"];
        scripted_libp2p(|| 1);
        let e = serve(
            &engine(),
            &json!({ "scope": SCOPE, "advertiseAddrs": addrs }),
        )
        .unwrap_err();
        assert_eq!(e, "mountProtocol: refused in test");
        assert_eq!(lp::fake::methods(), ["mountProtocol"]);

        libp2p_refusing(&["discoStartAdvertising"], || 1);
        let e = serve(
            &engine(),
            &json!({ "scope": SCOPE, "advertise": true, "advertiseAddrs": addrs }),
        )
        .unwrap_err();
        assert_eq!(e, "advertise: discoStartAdvertising: refused in test");
        let data = service_data(&[(SCOPE, "")]).unwrap();
        let b64url = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            data.as_bytes(),
        );
        assert_eq!(
            ad_calls(),
            [
                ("mountProtocol".to_string(), json!([Toy::CODEC])),
                (
                    "createXpr".to_string(),
                    json!([addrs, { Toy::CODEC: { "_bytes": b64url } }, lp::fake::START_S])
                ),
                (
                    "discoStartAdvertising".to_string(),
                    json!([Toy::CODEC, data, "XPRB64"])
                ),
            ]
        );
        assert_eq!(
            lp::fake::methods(),
            [
                "mountProtocol",
                "connectedPeers",
                "createXpr",
                "discoStartAdvertising"
            ]
        );
        let e = serve(&engine(), &json!({ "scope": SCOPE, "advertiseAddrs": [7] })).unwrap_err();
        assert!(e.contains("advertiseAddrs must be an array"), "got: {e}");

        libp2p_refusing(&["discoStartAdvertising"], || 1);
        let _ = serve(&engine(), &json!({ "scope": SCOPE, "advertise": true }));
        assert_eq!(
            ad_calls()[1],
            (
                "discoStartAdvertising".to_string(),
                json!([Toy::CODEC, data, ""])
            )
        );
        lp::fake::clear();
    }

    #[test]
    fn serve_validates_its_own_arguments() {
        let e = engine();
        for (args, needle) in [
            (json!({}), "missing scope"),
            (
                json!({ "scope": SCOPE, "advertise": "yes" }),
                "advertise must be a boolean",
            ),
            (
                json!({ "scope": SCOPE, "confirmBudgetSec": 0 }),
                "confirmBudgetSec must be a positive integer",
            ),
            (
                json!({ "scope": SCOPE, "authVerifiers": "oops" }),
                "must be an object",
            ),
            (
                json!({ "scope": SCOPE, "authVerifiers": { "t": "oops" } }),
                "authVerifiers['t'] must be an object",
            ),
            (
                json!({ "scope": SCOPE, "authVerifiers": { "t": {} } }),
                "needs a module",
            ),
            (
                json!({ "scope": SCOPE, "authVerifiers": { "peer-any": {} } }),
                "authVerifiers['peer-any'] needs a module: unknown auth_type 'peer-any'",
            ),
            (
                json!({ "scope": SCOPE, "authVerifiers": { "t": { "module": 7 } } }),
                "module must be a non-empty string",
            ),
            (
                json!({ "scope": SCOPE, "authVerifiers": { "t": { "module": "nope_module" } } }),
                "authVerifiers['t']",
            ),
        ] {
            let err = serve(&e, &args).unwrap_err();
            assert!(err.contains(needle), "{args}: {err}");
        }
    }

    #[test]
    fn a_re_serve_while_the_worker_serves_calls_no_libp2p_and_waits_for_nothing() {
        let e = engine();
        let args = json!({ "scope": SCOPE }).to_string();
        let wish = spec(&service_data(&[(SCOPE, "")]).unwrap());

        *lock(&e.ads.wanted) = Some(spec("mid"));
        *lock(&e.ads.placed) = Some(spec("old"));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let worker_engine = Arc::clone(&e);
        let worker = std::thread::spawn(move || {
            lp::fake::install(Box::new(move |_, m, _| {
                if m == "discoStopAdvertising" {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                }
                Ok(json!(true))
            }));
            let mut adv = placed(spec("old"), 1);
            let placed = adv.reconcile(&worker_engine.ads, Toy::CODEC, false, 1);
            (adv, placed)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the worker is inside its libp2p call");

        let mut state = ServeState {
            mounted: true,
            advertiser: None,
        };
        lp::fake::install(Box::new(|_, m, _| Err(format!("unscripted {m}"))));
        let t = Instant::now();
        let reply = e.serve(&mut state, &args).unwrap();
        let waited = t.elapsed();
        let _ = release_tx.send(());
        let (mut adv, placed) = worker.join().unwrap();
        assert!(
            waited < Duration::from_secs(1),
            "serve waited {waited:?} on the worker"
        );
        assert!(lp::fake::calls().is_empty(), "{:?}", lp::fake::methods());
        assert_eq!(reply["advertisePending"], json!(true));
        assert_eq!(reply["advertised"], json!(false));
        assert_eq!(reply["scopes"], json!([SCOPE]));

        placed.unwrap();
        assert_eq!(*lock(&e.ads.placed), Some(spec("mid")));
        scripted_libp2p(|| 1);
        adv.tick(&e.ads, Toy::CODEC).unwrap();
        assert_eq!(*lock(&e.ads.placed), Some(wish));

        lp::fake::install(Box::new(|_, m, _| Err(format!("unscripted {m}"))));
        let reply = e.serve(&mut state, &args).unwrap();
        assert!(lp::fake::calls().is_empty(), "{:?}", lp::fake::methods());
        assert_eq!(reply["advertised"], json!(true));
        assert_eq!(reply.get("advertisePending"), None);
        lp::fake::clear();
    }

    #[test]
    fn a_request_is_refused_before_any_verifier_or_chain_call() {
        let e = engine();
        lp::fake::install(Box::new(|_, m, _| Err(format!("unscripted {m}"))));

        let undecodable = SponsorResponse::decode(&e.handle_request(&[0xff], None)).unwrap();
        assert_eq!(undecodable.request_id, "");
        let (code, why) = refusal(&undecodable);
        assert_eq!(code, "decode");
        assert!(why.starts_with("decode error: "), "{why}");

        let unconfigured = ask(&e, "r", "", "x");
        assert_eq!(unconfigured.request_id, "r");
        assert_eq!(
            refusal(&unconfigured),
            ("unconfigured", "service not configured")
        );

        let _ = serve(&e, &json!({ "scope": SCOPE, "advertise": false }));
        assert_eq!(refusal(&ask(&e, "r", "", "")), ("invalid", "nothing asked"));
        let mut not_text = request("r", "", "x");
        not_text.action = vec![0xff];
        assert_eq!(refusal(&send(&e, &not_text)).0, "invalid");
        let mut other_kind = request("r", "", "x");
        other_kind.action_kind = "other/kind".into();
        assert_eq!(
            refusal(&send(&e, &other_kind)),
            ("scope_not_served", "action kind not served: other/kind")
        );
        let mut elsewhere = request("r", "", "x");
        elsewhere.scope = Some("s2".into());
        assert_eq!(
            refusal(&send(&e, &elsewhere)),
            ("scope_not_served", "scope not served")
        );
        assert_eq!(lp::fake::methods(), ["mountProtocol"]);
        lp::fake::clear();
    }

    #[test]
    fn an_open_provider_executes_without_a_verifier() {
        let e = engine();
        lp::fake::install(Box::new(|_, m, a| match m {
            "submit" => Ok(json!({ "did": a[0], "budget": a[1] })),
            m => Err(format!("unscripted {m}")),
        }));
        let _ = serve(
            &e,
            &json!({ "scope": SCOPE, "advertise": false, "confirmBudgetSec": 7 }),
        );
        let mut named = request("r", "", "x");
        named.scope = Some(SCOPE.into());
        let resp = send(&e, &named);
        assert_eq!(grant(&resp), json!({ "did": "x", "budget": 7 }));
        assert_eq!((resp.message, resp.code), (None, None));
        assert_eq!(lp::fake::methods(), ["mountProtocol", "submit"]);
        lp::fake::clear();
    }

    const PEER: &str = "12D3KooWA1yXQfKD3c8QznGkpf1ZepPH1FQKwAwMxbTh1feQsapZ";
    const OTHER_PEER: &str = "16Uiu2HAkyiMKmjcAj4FS5jot1jMZB73mnY3wJnSTKZmTBhrFJEaT";

    fn peer_engine() -> Arc<Engine<Toy>> {
        Arc::new(Engine::with_vectors(
            Toy,
            VerifyRegistry::new()
                .scheme(auth_vectors::scheme::Peer)
                .authoriser(auth_vectors::authoriser::Any)
                .authoriser(auth_vectors::authoriser::Allowlist),
        ))
    }

    #[test]
    fn a_vector_of_the_engines_own_is_verified_without_a_module() {
        let store = tmp("own");
        lp::fake::install(Box::new(|_, m, _| match m {
            "submit" => Ok(json!({ "landed": true })),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = peer_engine();
        let args = json!({
            "scope": SCOPE,
            "advertise": false,
            "consumedNullifiersPath": store,
            "authVerifiers": {
                "peer-any": {},
                "peer-allowlist": { "config": { "allowlist": [PEER] } },
            },
        });
        assert_eq!(
            serve(&e, &args).unwrap_err(),
            "mountProtocol: refused in test"
        );
        let from = |id: &str, auth_type: &str, peer: &str| {
            let frame = e.handle_request(&request(id, auth_type, "x").encode(), Some(peer));
            SponsorResponse::decode(&frame).unwrap()
        };
        assert_eq!(
            grant(&from("r1", "peer-any", PEER)),
            json!({ "landed": true })
        );
        assert_eq!(refusal(&from("r2", "peer-any", PEER)).0, "credential_used");
        assert_eq!(
            grant(&from("r3", "peer-allowlist", PEER)),
            json!({ "landed": true })
        );
        let off_the_list = from("r4", "peer-allowlist", OTHER_PEER);
        let (code, why) = refusal(&off_the_list);
        assert_eq!(code, "auth_rejected");
        assert!(why.starts_with("peer not allowlisted: "), "{why}");
        let no_peer = e.handle_request(&request("r5", "peer-any", "x").encode(), None);
        let no_peer = SponsorResponse::decode(&no_peer).unwrap();
        let (code, why) = refusal(&no_peer);
        assert_eq!(code, "verifier");
        assert!(why.starts_with("auth vector peer-any: "), "{why}");
        assert_eq!(lp::fake::methods(), ["mountProtocol", "submit", "submit"]);
        lp::fake::clear();
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn serve_refuses_an_own_vector_it_cannot_answer_or_configure() {
        let e = peer_engine();
        for (verifiers, needle) in [
            (
                json!({ "eth-any": {} }),
                "authVerifiers['eth-any'] needs a module: unknown auth_type 'eth-any'",
            ),
            (
                json!({ "peer-allowlist": {} }),
                "authVerifiers['peer-allowlist']: config.allowlist",
            ),
            (
                json!({ "peer-allowlist": { "config": { "allowlist": ["nobody"] } } }),
                "authVerifiers['peer-allowlist']: peer id 'nobody'",
            ),
        ] {
            let args = json!({ "scope": SCOPE, "advertise": false, "authVerifiers": verifiers });
            let err = serve(&e, &args).unwrap_err();
            assert!(err.contains(needle), "{args}: {err}");
        }
    }

    #[test]
    fn the_verifier_judges_the_services_domain_and_the_requests_digest() {
        let store = tmp("verify");
        let digest = hex::encode(request("r", "t", "x").action_digest());
        lp::fake::install(Box::new(move |target, m, a| match m {
            auth_vector::VERIFY_METHOD => {
                assert_eq!(target, "verifier_module");
                let req: Value = serde_json::from_str(a[0].as_str().unwrap()).unwrap();
                assert_eq!(req["auth_type"], "t");
                assert_eq!(req["domain"], "toy");
                assert_eq!(req["action_hex"], digest);
                assert_eq!(req["payload_hex"], "");
                assert_eq!(req["config"], json!({ "k": 1 }));
                assert_eq!(req["peer_id"], "peer");
                Ok(json!({ "ok": false, "reason": "not on the list" }))
            }
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = vector_engine(&store);
        assert_eq!(
            refusal(&ask(&e, "r", "t", "x")),
            ("auth_rejected", "not on the list")
        );
        assert_eq!(
            refusal(&ask(&e, "r", "other", "x")),
            (
                "auth_type_not_served",
                "unsupported authentication_type: 'other'"
            )
        );
        lp::fake::clear();
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn a_credential_is_spent_once_per_scope_and_vector() {
        let store = tmp("spend");
        lp::fake::install(Box::new(|_, m, _| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": " AA " })),
            "submit" => Ok(json!({ "landed": true })),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = vector_engine(&store);
        assert_eq!(grant(&ask(&e, "r1", "t", "x")), json!({ "landed": true }));
        let nul = auth_vector::namespaced_nullifier(SCOPE, "t", "aa");
        assert!(crate::nullifiers::load_nullifiers(&store)
            .unwrap()
            .contains(&nul));
        assert_eq!(
            refusal(&ask(&e, "r2", "t", "y")),
            (
                "credential_used",
                format!("credential already used: {nul}").as_str()
            )
        );
        assert_eq!(grant(&ask(&e, "r3", "t", "done-before")), "settled");
        assert_eq!(
            lp::fake::methods()
                .iter()
                .filter(|m| *m == "submit")
                .count(),
            1
        );
        lp::fake::clear();
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn a_reservation_is_released_only_when_nothing_was_submitted() {
        let store = tmp("release");
        lp::fake::install(Box::new(|_, m, a| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "bb" })),
            "submit" if a[0] == "full" => Ok(json!({ "error": "the registry is full" })),
            "submit" => Err("submit: no answer".into()),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = vector_engine(&store);
        let nul = auth_vector::namespaced_nullifier(SCOPE, "t", "bb");
        let spent = || {
            crate::nullifiers::load_nullifiers(&store)
                .unwrap()
                .contains(&nul)
        };

        let full = ask(&e, "r1", "t", "full");
        assert_eq!(full.status, Status::NotSubmitted);
        assert_eq!(full.message.as_deref(), Some("the registry is full"));
        assert_eq!(full.code, None);
        assert!(!spent());
        assert_eq!(ask(&e, "r2", "t", "full").status, Status::NotSubmitted);

        let lost = ask(&e, "r3", "t", "lost");
        assert_eq!(lost.status, Status::Unconfirmed, "{lost:?}");
        assert!(spent());
        assert_eq!(refusal(&ask(&e, "r4", "t", "lost")).0, "credential_used");
        lp::fake::clear();
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn a_credential_with_several_uses_stays_with_its_first_account() {
        let store = tmp("uses");
        lp::fake::install(Box::new(|_, m, a| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "cc" })),
            "submit" if a[0] == "acct:alice/full" => Ok(json!({ "error": "full" })),
            "submit" => Ok(json!({ "landed": a[0] })),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = vector_engine(&store);
        let nul = auth_vector::namespaced_nullifier(SCOPE, "t", "cc");
        let lines = || {
            let mut l: Vec<String> = crate::nullifiers::load_nullifiers(&store)
                .unwrap()
                .into_iter()
                .collect();
            l.sort();
            l
        };

        assert_eq!(
            grant(&ask(&e, "r1", "t", "acct:alice/1"))["landed"],
            "acct:alice/1"
        );
        assert_eq!(lines(), [nul.clone(), format!("{nul}@alice")]);
        assert_eq!(
            refusal(&ask(&e, "r2", "t", "acct:bob/1")),
            (
                "credential_used",
                format!("credential already used for alice: {nul}").as_str()
            )
        );
        let full = ask(&e, "r3", "t", "acct:alice/full");
        assert_eq!(
            (full.status, full.message.as_deref()),
            (Status::NotSubmitted, Some("full"))
        );
        assert_eq!(lines(), [nul.clone(), format!("{nul}@alice")]);
        grant(&ask(&e, "r4", "t", "acct:alice/2"));
        grant(&ask(&e, "r5", "t", "acct:alice/3"));
        assert_eq!(
            lines(),
            [
                nul.clone(),
                format!("{nul}#1"),
                format!("{nul}#2"),
                format!("{nul}@alice")
            ]
        );
        assert_eq!(
            refusal(&ask(&e, "r6", "t", "acct:alice/4")),
            (
                "credential_used",
                format!("credential already used: {nul}").as_str()
            )
        );

        lp::fake::install(Box::new(|_, m, _| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "cc#1" })),
            m => Err(format!("unscripted {m}")),
        }));
        assert_eq!(
            refusal(&ask(&e, "r7", "t", "x")),
            (
                "verifier",
                "auth verifier verifier_module: malformed nullifier"
            )
        );
        lp::fake::clear();
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn settled_and_refused_requests_do_not_wait_behind_an_in_flight_execute() {
        let store = tmp("concurrent-settled");
        lp::fake::install(Box::new(|_, m, _| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "aa" })),
            "submit" => Ok(json!({ "landed": true })),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = vector_engine(&store);

        // First spend "aa" so "done-before" can hit settled() while another execute() is blocked.
        assert_eq!(
            grant(&ask(&e, "r0", "t", "first")),
            json!({ "landed": true })
        );

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let blocker_engine = Arc::clone(&e);
        let blocker = std::thread::spawn(move || {
            lp::fake::install(Box::new(move |_, m, _| match m {
                auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "bb" })),
                "submit" => {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    Ok(json!({ "landed": "slow" }))
                }
                m => Err(format!("unscripted {m}")),
            }));
            let resp = ask(&blocker_engine, "r1", "t", "slow");
            lp::fake::clear();
            resp
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("slow request entered execute()");

        let t0 = Instant::now();
        assert_eq!(grant(&ask(&e, "r2", "t", "done-before")), "settled");
        assert_eq!(refusal(&ask(&e, "r3", "t", "other")).0, "credential_used");
        assert_eq!(refusal(&ask(&e, "r4", "t", "")).0, "invalid");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "fast paths waited {:?}",
            t0.elapsed()
        );

        let _ = release_tx.send(());
        assert_eq!(grant(&blocker.join().unwrap()), json!({ "landed": "slow" }));
        lp::fake::clear();
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn full_execution_queue_returns_not_submitted_without_spending_nullifier() {
        let store = tmp("queue-full");
        lp::fake::install(Box::new(|_, m, _| match m {
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = Arc::new(Engine::new(Toy));
        let mut state = ServeState::default();
        let _ = e.serve(
            &mut state,
            &json!({
                "scope": SCOPE,
                "maxQueueDepth": 1,
                "authVerifiers": { "t": { "module": "ver" } },
                "consumedNullifiersPath": store,
            })
            .to_string(),
        );

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let blocker_engine = Arc::clone(&e);
        let blocker = std::thread::spawn(move || {
            lp::fake::install(Box::new(move |_, m, _| match m {
                auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "n1" })),
                "submit" => {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    Ok(json!({ "landed": "first" }))
                }
                m => Err(format!("unscripted {m}")),
            }));
            let resp = ask(&blocker_engine, "r1", "t", "slow");
            lp::fake::clear();
            resp
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first request entered execute()");

        // While the 1-slot queue is occupied, a second fresh request fails fast with
        // Status::NotSubmitted and must NOT spend its nullifier ("n2").
        lp::fake::install(Box::new(|_, m, _| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "n2" })),
            "submit" => Ok(json!({ "landed": "second" })),
            m => Err(format!("unscripted {m}")),
        }));
        let t0 = Instant::now();
        let busy_resp = ask(&e, "r2", "t", "burst");
        assert_eq!(busy_resp.status, Status::NotSubmitted);
        assert!(
            busy_resp
                .message
                .as_deref()
                .is_some_and(|m| m.contains("queue full")),
            "unexpected busy message: {:?}",
            busy_resp.message
        );
        assert!(t0.elapsed() < Duration::from_secs(1));

        let _ = release_tx.send(());
        assert_eq!(
            grant(&blocker.join().unwrap()),
            json!({ "landed": "first" })
        );

        // Once the queue drains, "n2" succeeds cleanly because its nullifier was never spent.
        assert_eq!(
            grant(&ask(&e, "r3", "t", "burst")),
            json!({ "landed": "second" })
        );
        lp::fake::clear();
        let _ = std::fs::remove_file(&store);
    }

    struct InterleavedService {
        settled_entered: Mutex<Option<mpsc::Sender<()>>>,
        settled_release: Mutex<Option<mpsc::Receiver<()>>>,
        exec_entered: Mutex<Option<mpsc::Sender<()>>>,
        exec_release: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl InterleavedService {
        fn new(
            settled_entered: mpsc::Sender<()>,
            settled_release: mpsc::Receiver<()>,
            exec_entered: Option<mpsc::Sender<()>>,
            exec_release: Option<mpsc::Receiver<()>>,
        ) -> Self {
            Self {
                settled_entered: Mutex::new(Some(settled_entered)),
                settled_release: Mutex::new(Some(settled_release)),
                exec_entered: Mutex::new(exec_entered),
                exec_release: Mutex::new(exec_release),
            }
        }
    }

    impl Service for InterleavedService {
        type Cfg = String;
        type Body = String;
        type Job = String;
        type Grant = Value;

        const NAME: &'static str = "interleaved";
        const CODEC: &'static str = "/test/interleaved/1.0.0";
        const DOMAIN: &'static str = "interleaved";
        const ACTION_KIND: &'static str = "interleaved/do";

        fn configure(&self, args: &Value) -> Result<Configured<String>, String> {
            let scope = args
                .get("scope")
                .and_then(Value::as_str)
                .ok_or("missing scope")?;
            Ok(Configured {
                cfg: scope.to_string(),
                scopes: vec![scope.to_string()],
                reply: json!({ "scopes": [scope] }),
            })
        }

        fn parse(&self, action: &[u8]) -> Result<String, String> {
            String::from_utf8(action.to_vec()).map_err(|e| format!("action: {e}"))
        }

        fn precheck(&self, what: &String) -> Result<(), String> {
            if what.is_empty() {
                return Err("nothing asked".into());
            }
            Ok(())
        }

        fn admit(&self, cfg: &String, scope: Option<&str>, _: &String) -> Result<String, Denial> {
            if scope.is_some_and(|s| s != cfg) {
                return Err(Denial::scope("scope not served".into()));
            }
            Ok(cfg.to_owned())
        }

        fn scope<'a>(&self, job: &'a String) -> &'a str {
            job
        }

        fn spend(&self, _: &String, what: &String, _: &String) -> Spend {
            if let Some(rest) = what.strip_prefix("acct:") {
                Spend {
                    uses: 3,
                    tie: Some(rest.split('/').next().unwrap_or("").to_string()),
                }
            } else if let Some(rest) = what.strip_prefix("exhaust:") {
                Spend {
                    uses: 2,
                    tie: Some(rest.split('/').next().unwrap_or("").to_string()),
                }
            } else {
                Spend { uses: 3, tie: None }
            }
        }

        fn settled(&self, _: &String, what: &String, _: &String) -> Option<Value> {
            if what.ends_with("/pause") {
                if let Some(tx) = lock(&self.settled_entered).take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = lock(&self.settled_release).take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
            None
        }

        fn execute(
            &self,
            _: &String,
            what: &String,
            _: &String,
            _: u64,
        ) -> Result<Value, ExecError> {
            if what.ends_with("/block-fail") {
                if let Some(tx) = lock(&self.exec_entered).take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = lock(&self.exec_release).take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
                return Err(ExecError::permanent_not_submitted("aborted"));
            }
            Ok(json!({ "landed": what }))
        }

        fn encode_grant(&self, grant: &Value) -> Vec<u8> {
            grant.to_string().into_bytes()
        }
    }

    fn interleaved_req(id: &str, what: &str) -> Vec<u8> {
        SponsorRequest {
            request_id: id.into(),
            authentication_type: b"t".to_vec(),
            authentication_payload: Vec::new(),
            action_kind: InterleavedService::ACTION_KIND.into(),
            action: what.as_bytes().to_vec(),
            scope: None,
        }
        .encode()
    }

    #[test]
    fn interleaved_tie_conflict_across_settled_lock_drop_is_rejected_safely() {
        let store = tmp("tie-toctou");
        let (settled_entered_tx, settled_entered_rx) = mpsc::channel();
        let (settled_release_tx, settled_release_rx) = mpsc::channel();
        let (exec_entered_tx, exec_entered_rx) = mpsc::channel();
        let (exec_release_tx, exec_release_rx) = mpsc::channel();

        let e = Arc::new(Engine::new(InterleavedService::new(
            settled_entered_tx,
            settled_release_rx,
            Some(exec_entered_tx),
            Some(exec_release_rx),
        )));
        lp::fake::install(Box::new(|_, m, _| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "dd" })),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let args = json!({
            "scope": SCOPE,
            "advertise": false,
            "consumedNullifiersPath": store,
            "authVerifiers": { "t": { "module": "ver" } },
        });
        assert_eq!(
            e.serve(&mut ServeState::default(), &args.to_string())
                .unwrap_err(),
            "mountProtocol: refused in test"
        );

        let nul = auth_vector::namespaced_nullifier(SCOPE, "t", "dd");
        let lines = || {
            let mut l: Vec<String> = crate::nullifiers::load_nullifiers(&store)
                .unwrap()
                .into_iter()
                .collect();
            l.sort();
            l
        };

        // Spend slot 0 untied so subsequent calls enter settled() after dropping the first lock.
        let r0 = SponsorResponse::decode(&e.handle_request(&interleaved_req("r0", "untied"), None))
            .unwrap();
        assert_eq!(grant(&r0), json!({ "landed": "untied" }));

        // Bob reads stale (free = nul#1, tied = None) under lock 1 and pauses in settled().
        let bob_engine = Arc::clone(&e);
        let bob = std::thread::spawn(move || {
            lp::fake::install(Box::new(|_, m, _| match m {
                auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "dd" })),
                m => Err(format!("unscripted {m}")),
            }));
            let resp = SponsorResponse::decode(
                &bob_engine.handle_request(&interleaved_req("bob", "acct:bob/pause"), None),
            )
            .unwrap();
            lp::fake::clear();
            resp
        });
        settled_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("bob entered settled()");

        // While Bob holds no lock: Alice #1 reserves nul#1 + nul@alice and blocks in execute(),
        // Alice #2 reserves nul#2 and queues on executing, then Alice #1 returns NotSubmitted
        // (releasing nul#1 while keeping nul@alice because nul#2 is still spent) and Alice #2
        // succeeds. That leaves nul#1 FREE again while nul@alice IS TIED — the exact stale state
        // where only re-checking tie under the second lock catches Bob's conflict.
        let a1_engine = Arc::clone(&e);
        let alice1 = std::thread::spawn(move || {
            lp::fake::install(Box::new(|_, m, _| match m {
                auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "dd" })),
                m => Err(format!("unscripted {m}")),
            }));
            let resp = SponsorResponse::decode(
                &a1_engine.handle_request(&interleaved_req("a1", "acct:alice/block-fail"), None),
            )
            .unwrap();
            lp::fake::clear();
            resp
        });
        exec_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("alice1 entered execute()");

        let a2_engine = Arc::clone(&e);
        let alice2 = std::thread::spawn(move || {
            lp::fake::install(Box::new(|_, m, _| match m {
                auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "dd" })),
                m => Err(format!("unscripted {m}")),
            }));
            let resp = SponsorResponse::decode(
                &a2_engine.handle_request(&interleaved_req("a2", "acct:alice/ok"), None),
            )
            .unwrap();
            lp::fake::clear();
            resp
        });

        let slot2 = format!("{nul}#2");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !crate::nullifiers::load_nullifiers(&store)
            .unwrap()
            .contains(&slot2)
        {
            assert!(Instant::now() < deadline, "alice2 did not reserve {slot2}");
            std::thread::sleep(Duration::from_millis(5));
        }

        let _ = exec_release_tx.send(());
        assert_eq!(alice1.join().unwrap().status, Status::NotSubmitted);
        assert_eq!(
            grant(&alice2.join().unwrap()),
            json!({ "landed": "acct:alice/ok" })
        );
        assert_eq!(
            lines(),
            [nul.clone(), format!("{nul}#2"), format!("{nul}@alice")]
        );

        // Resume Bob: lock 2 must re-check tie_prefix, reject cleanly, and write nothing.
        let _ = settled_release_tx.send(());
        let bob_resp = bob.join().unwrap();
        assert_eq!(
            refusal(&bob_resp),
            (
                "credential_used",
                format!("credential already used for alice: {nul}").as_str()
            )
        );
        assert_eq!(
            lines(),
            [nul.clone(), format!("{nul}#2"), format!("{nul}@alice")]
        );

        lp::fake::clear();
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn interleaved_same_tie_repicks_free_slot_and_exhaustion_is_rejected() {
        // Part 1: same-tie concurrent caller re-picks the remaining free slot under lock 2.
        let store1 = tmp("tie-repick");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let e1 = Arc::new(Engine::new(InterleavedService::new(
            entered_tx, release_rx, None, None,
        )));
        lp::fake::install(Box::new(|_, m, _| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "ee" })),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let _ = e1.serve(
            &mut ServeState::default(),
            &json!({
                "scope": SCOPE,
                "advertise": false,
                "consumedNullifiersPath": store1,
                "authVerifiers": { "t": { "module": "ver" } },
            })
            .to_string(),
        );
        let nul1 = auth_vector::namespaced_nullifier(SCOPE, "t", "ee");
        let r0 = SponsorResponse::decode(
            &e1.handle_request(&interleaved_req("r0", "acct:alice/1"), None),
        )
        .unwrap();
        assert_eq!(grant(&r0), json!({ "landed": "acct:alice/1" }));

        let e1_bg = Arc::clone(&e1);
        let slow = std::thread::spawn(move || {
            lp::fake::install(Box::new(|_, m, _| match m {
                auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "ee" })),
                m => Err(format!("unscripted {m}")),
            }));
            let resp = SponsorResponse::decode(
                &e1_bg.handle_request(&interleaved_req("r1", "acct:alice/pause"), None),
            )
            .unwrap();
            lp::fake::clear();
            resp
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("slow alice entered settled()");

        // Concurrent Alice takes nul1#1 while slow Alice is in settled().
        let fast = SponsorResponse::decode(
            &e1.handle_request(&interleaved_req("r2", "acct:alice/2"), None),
        )
        .unwrap();
        assert_eq!(grant(&fast), json!({ "landed": "acct:alice/2" }));

        // Slow Alice resumes and re-picks nul1#2 cleanly.
        let _ = release_tx.send(());
        assert_eq!(
            grant(&slow.join().unwrap()),
            json!({ "landed": "acct:alice/pause" })
        );
        let mut stored: Vec<String> = crate::nullifiers::load_nullifiers(&store1)
            .unwrap()
            .into_iter()
            .collect();
        stored.sort();
        assert_eq!(
            stored,
            [
                nul1.clone(),
                format!("{nul1}#1"),
                format!("{nul1}#2"),
                format!("{nul1}@alice"),
            ]
        );
        let _ = std::fs::remove_file(&store1);

        // Part 2: concurrent caller exhausts uses while another is paused in settled().
        let store2 = tmp("uses-exhaust-toctou");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let e2 = Arc::new(Engine::new(InterleavedService::new(
            entered_tx, release_rx, None, None,
        )));
        let _ = e2.serve(
            &mut ServeState::default(),
            &json!({
                "scope": SCOPE,
                "advertise": false,
                "consumedNullifiersPath": store2,
                "authVerifiers": { "t": { "module": "ver" } },
            })
            .to_string(),
        );
        let nul2 = auth_vector::namespaced_nullifier(SCOPE, "t", "ee");
        let r0 = SponsorResponse::decode(
            &e2.handle_request(&interleaved_req("r0", "exhaust:alice/1"), None),
        )
        .unwrap();
        assert_eq!(grant(&r0), json!({ "landed": "exhaust:alice/1" }));

        let e2_bg = Arc::clone(&e2);
        let late = std::thread::spawn(move || {
            lp::fake::install(Box::new(|_, m, _| match m {
                auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "ee" })),
                m => Err(format!("unscripted {m}")),
            }));
            let resp = SponsorResponse::decode(
                &e2_bg.handle_request(&interleaved_req("r1", "exhaust:alice/pause"), None),
            )
            .unwrap();
            lp::fake::clear();
            resp
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("late alice entered settled()");

        // Winner consumes the 2nd (and final) use while late is in settled().
        let winner = SponsorResponse::decode(
            &e2.handle_request(&interleaved_req("r2", "exhaust:alice/2"), None),
        )
        .unwrap();
        assert_eq!(grant(&winner), json!({ "landed": "exhaust:alice/2" }));

        let _ = release_tx.send(());
        assert_eq!(
            refusal(&late.join().unwrap()),
            (
                "credential_used",
                format!("credential already used: {nul2}").as_str()
            )
        );
        lp::fake::clear();
        let _ = std::fs::remove_file(&store2);
    }
}
