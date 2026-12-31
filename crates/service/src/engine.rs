use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use auth_vector::{
    AllocationOutcome, AuthType, OutcomeNotificationRef, Verdict, VerifyRegistry, VerifyRequest,
    VerifyRequestRef,
};
use paymaster_lp as lp;
use paymaster_wire::envelope::{SponsorRequest, SponsorResponse, Status};
use paymaster_wire::service_data;
use serde_json::{json, Value};

use crate::advert::{served_pairs_for, AdBoard, AdSpec};
use crate::jobs::{ActiveJob, JobOutcomeHook, JobStage, JobStore, LookupJob, TerminalJob};
use crate::live::{advertise_args, go_live, worker_loop, ServeState};
use crate::lock;
use crate::nullifiers::NullifierStore;

const AUTH_VERIFY_TIMEOUT_MS: i32 = 30_000;
const AUTH_OUTCOME_TIMEOUT_MS: i32 = 5_000;
const MAX_IN_FLIGHT_STREAMS: usize = 32;
pub const DEFAULT_CONFIRM_BUDGET_S: u64 = 150;
pub const DEFAULT_MAX_EXEC_QUEUE: usize = 4;
pub const DEFAULT_POLL_AFTER_MS: u64 = 2_000;
pub const QUEUE_FULL_CODE: &str = "queue_full";
pub const UNKNOWN_JOB_CODE: &str = "unknown_job";

#[derive(Debug)]
pub enum ExecError {
    NotSubmitted(String),
    Unconfirmed(String),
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
    type Body: Send + Sync + 'static;
    type Job: Send + Sync + 'static;
    type Grant: Send + 'static;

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
    fn execute_with_progress(
        &self,
        cfg: &Self::Cfg,
        body: &Self::Body,
        job: &Self::Job,
        confirm_budget_s: u64,
        _on_submitted: &mut dyn FnMut(&str),
    ) -> Result<Self::Grant, ExecError> {
        self.execute(cfg, body, job, confirm_budget_s)
    }
    fn encode_grant(&self, grant: &Self::Grant) -> Vec<u8>;
    fn grant_metadata(&self, _grant: &Self::Grant) -> Option<Value> {
        None
    }
}

struct VerifierEntry {
    module: Option<String>,
    config: Option<Value>,
    notify_outcome: bool,
}

struct Served<C> {
    service: C,
    scopes: Vec<String>,
    confirm_budget_s: u64,
    max_exec_queue: usize,
    auth_verifiers: HashMap<String, VerifierEntry>,
}

#[derive(Default)]
struct Stats {
    granted: AtomicU64,
    refused: AtomicU64,
    not_submitted: AtomicU64,
    unconfirmed: AtomicU64,
}

struct QueuedTask<C, B, J> {
    job_id: String,
    served: Arc<Served<C>>,
    body: B,
    job: J,
    outcome_hook: Option<JobOutcomeHook>,
    test_ctx: lp::TestContext,
}

struct Runtime<C, B, J> {
    nullifiers: NullifierStore,
    jobs: JobStore,
    queue: VecDeque<QueuedTask<C, B, J>>,
    worker_running: bool,
}

impl<C, B, J> Default for Runtime<C, B, J> {
    fn default() -> Self {
        Self {
            nullifiers: NullifierStore::default(),
            jobs: JobStore::default(),
            queue: VecDeque::new(),
            worker_running: false,
        }
    }
}

struct Inner<S: Service> {
    service: S,
    vectors: VerifyRegistry,
    served: Mutex<Option<Arc<Served<S::Cfg>>>>,
    runtime: Mutex<Runtime<S::Cfg, S::Body, S::Job>>,
    runtime_cv: Condvar,
    mounted: AtomicBool,
    stats: Stats,
    ads: AdBoard,
}

pub struct Engine<S: Service> {
    inner: Arc<Inner<S>>,
}

fn notify_outcome(
    service_name: &str,
    domain: &str,
    hook: &JobOutcomeHook,
    outcome: AllocationOutcome,
    grant: Option<&Value>,
    reason: Option<&str>,
) {
    let note = OutcomeNotificationRef {
        outcome,
        auth_type: &hook.auth_type,
        domain,
        scope: &hook.scope,
        action_hex: &hook.action_hex,
        nullifier: hook.nullifier.as_deref(),
        identity: hook.identity.as_deref(),
        scheme: hook.scheme.as_deref(),
        grant,
        reason,
    };
    match serde_json::to_string(&note) {
        Ok(payload) => {
            if let Err(e) = lp::call_module_json(
                &hook.module,
                auth_vector::OUTCOME_METHOD,
                &json!([payload]),
                AUTH_OUTCOME_TIMEOUT_MS,
            ) {
                eprintln!(
                    "{service_name}: {} to {} failed: {e}",
                    auth_vector::OUTCOME_METHOD,
                    hook.module
                );
            }
        }
        Err(e) => {
            eprintln!("{service_name}: serialize outcome notification: {e}");
        }
    }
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

fn accepted_response(
    request_id: String,
    job_id: String,
    stage: JobStage,
    tx_hash: Option<String>,
) -> SponsorResponse {
    SponsorResponse {
        request_id,
        status: Status::Accepted,
        job_id: Some(job_id),
        poll_after_ms: Some(DEFAULT_POLL_AFTER_MS),
        stage: Some(stage.as_str().to_owned()),
        tx_hash,
        ..Default::default()
    }
}

fn terminal_response(
    request_id: String,
    job_id: Option<String>,
    outcome: TerminalJob,
) -> SponsorResponse {
    match outcome {
        TerminalJob::Granted(bytes) => SponsorResponse {
            request_id,
            status: Status::Granted,
            result: Some(bytes),
            job_id,
            ..Default::default()
        },
        TerminalJob::NotSubmitted(message) => SponsorResponse {
            request_id,
            status: Status::NotSubmitted,
            message: Some(message),
            job_id,
            ..Default::default()
        },
        TerminalJob::Unconfirmed(message) => SponsorResponse {
            request_id,
            status: Status::Unconfirmed,
            message: Some(message),
            job_id,
            ..Default::default()
        },
    }
}

fn refused_response(request_id: String, code: Refusal, message: String) -> SponsorResponse {
    SponsorResponse {
        request_id,
        status: Status::Refused,
        message: Some(message),
        code: Some(code.code().to_owned()),
        ..Default::default()
    }
}

impl<S: Service> Engine<S> {
    pub fn new(service: S) -> Self {
        Self::with_vectors(service, VerifyRegistry::new())
    }

    pub fn with_vectors(service: S, vectors: VerifyRegistry) -> Self {
        Engine {
            inner: Arc::new(Inner {
                service,
                vectors,
                served: Mutex::new(None),
                runtime: Mutex::default(),
                runtime_cv: Condvar::new(),
                mounted: AtomicBool::new(false),
                stats: Stats::default(),
                ads: AdBoard::default(),
            }),
        }
    }

    pub fn service(&self) -> &S {
        &self.inner.service
    }

    /// Waits for all queued and running background execution jobs to drain.
    pub fn wait_idle(&self) {
        let mut rt = lock(&self.inner.runtime);
        while rt.worker_running || !rt.queue.is_empty() {
            rt = self
                .inner
                .runtime_cv
                .wait(rt)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    pub fn serve(&self, state: &mut ServeState, args_json: &str) -> Result<Value, String> {
        let mut a: Value =
            serde_json::from_str(args_json).map_err(|e| format!("serve args: {e}"))?;
        let Configured {
            cfg,
            scopes,
            mut reply,
        } = self.inner.service.configure(&a)?;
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

        let mut auth_verifiers: HashMap<String, VerifierEntry> = HashMap::new();
        match a.get_mut("authVerifiers").map(Value::take) {
            None | Some(Value::Null) => {}
            Some(Value::Object(map)) => {
                for (atype, mut v) in map {
                    if !v.is_object() {
                        return Err(format!(
                            "authVerifiers['{atype}'] must be an object of {{module?, config?, notifyOutcome?}}"
                        ));
                    }
                    let config = v.get_mut("config").map(Value::take);
                    let notify_outcome = match v.get("notifyOutcome") {
                        None | Some(Value::Null) => false,
                        Some(Value::Bool(b)) => *b,
                        Some(_) => {
                            return Err(format!(
                                "authVerifiers['{atype}']: notifyOutcome must be a boolean"
                            ))
                        }
                    };
                    let module = match v.get_mut("module").map(Value::take) {
                        None | Some(Value::Null) => {
                            if notify_outcome {
                                return Err(format!(
                                    "authVerifiers['{atype}']: notifyOutcome requires an external module"
                                ));
                            }
                            let (scheme, authoriser) = AuthType::parse(&atype)
                                .and_then(|t| self.inner.vectors.resolve(&t))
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
                    auth_verifiers.insert(
                        atype,
                        VerifierEntry {
                            module,
                            config,
                            notify_outcome,
                        },
                    );
                }
            }
            Some(_) => {
                return Err(
                    "authVerifiers must be an object of {type: {module?, config?, notifyOutcome?}}"
                        .into(),
                )
            }
        }

        let data = match advertise_wanted {
            Some(false) => None,
            _ => Some(service_data(&served_pairs_for(&scopes, &auth_verifiers))?),
        };

        let nullifiers_path = a
            .get("consumedNullifiersPath")
            .and_then(Value::as_str)
            .unwrap_or("");
        let served = Arc::new(Served {
            service: cfg,
            scopes,
            confirm_budget_s,
            max_exec_queue,
            auth_verifiers,
        });

        let recovered = {
            let mut rt = lock(&self.inner.runtime);
            rt.nullifiers
                .open(nullifiers_path)
                .map_err(|e| format!("nullifier store: {e}"))?;
            rt.jobs
                .open(nullifiers_path)
                .map_err(|e| format!("job store: {e}"))?
        };
        *lock(&self.inner.served) = Some(Arc::clone(&served));
        self.recover_jobs(&served, recovered)?;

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
        let spawn_worker = go_live(
            state,
            &self.inner.ads,
            S::CODEC,
            wanted,
            advertise_wanted,
            &mut reply,
        );
        if state.mounted {
            self.inner.mounted.store(true, Ordering::SeqCst);
        }
        if spawn_worker? {
            let inner = Arc::clone(&self.inner);
            std::thread::spawn(move || Inner::serve_worker_loop(inner));
        }
        Ok(reply)
    }

    pub fn status(&self) -> Value {
        let served = lock(&self.inner.served).as_ref().map(Arc::clone);
        let ad = self.inner.ads.status();
        let in_flight = lock(&self.inner.runtime).jobs.active_count();
        let (serving, scopes, auth_types, max_queue_depth, confirm_budget_s) = match &served {
            Some(s) => {
                let mut types: Vec<&str> = s.auth_verifiers.keys().map(String::as_str).collect();
                types.sort_unstable();
                (
                    true,
                    s.scopes.clone(),
                    types,
                    s.max_exec_queue,
                    s.confirm_budget_s,
                )
            }
            None => (false, Vec::new(), Vec::new(), 0, 0),
        };
        let mut out = json!({
            "serving": serving,
            "mounted": self.inner.mounted.load(Ordering::SeqCst),
            "scopes": scopes,
            "authTypes": auth_types,
            "advertised": ad.advertised,
            "advertisedToPeers": ad.advertised_to_peers,
            "advertisePending": ad.advertise_pending,
            "inFlight": in_flight,
            "maxQueueDepth": max_queue_depth,
            "confirmBudgetSec": confirm_budget_s,
            "counts": {
                "granted": self.inner.stats.granted.load(Ordering::Relaxed),
                "refused": self.inner.stats.refused.load(Ordering::Relaxed),
                "notSubmitted": self.inner.stats.not_submitted.load(Ordering::Relaxed),
                "unconfirmed": self.inner.stats.unconfirmed.load(Ordering::Relaxed),
            },
        });
        if let Some(err) = ad.last_advertise_error {
            out["advertiseError"] = json!(err);
        }
        if let Some(at) = ad.last_advertised_at {
            out["lastAdvertisedAt"] = json!(at);
        }
        if let Some(service_id) = ad.service_id {
            out["serviceId"] = json!(service_id);
        }
        if let Some(service_data) = ad.service_data {
            out["serviceData"] = json!(service_data);
        }
        out
    }

    pub fn stop(&self) -> Result<Value, String> {
        let was_serving = lock(&self.inner.served).take().is_some();
        match self.inner.ads.stop(S::CODEC) {
            Ok(()) => Ok(json!({
                "stopped": true,
                "wasServing": was_serving,
                "advertised": false,
            })),
            Err(e) => {
                let advertised = lock(&self.inner.ads.placed).is_some();
                Ok(json!({
                    "stopped": true,
                    "wasServing": was_serving,
                    "advertised": advertised,
                    "advertiseError": e,
                }))
            }
        }
    }

    /// Reconciles active jobs persisted across a restart before `serve` accepts new traffic:
    /// - `Queued` jobs never entered `execute()`, so if settled on-chain they become `Granted`;
    ///   otherwise admissible jobs are re-enqueued onto the background worker, and inadmissible
    ///   ones (e.g. scope dropped on restart) are dropped without burning their nullifiers.
    /// - `Submitting` / `Submitted` jobs crashed while an RPC may have been in flight (their
    ///   nullifiers are already in `NullifierStore`); if settled on-chain they become `Granted`,
    ///   otherwise `Unconfirmed` (upgradable via `settled()` on later `QueryStatus` polls).
    fn recover_jobs(
        &self,
        served: &Arc<Served<S::Cfg>>,
        recovered: Vec<ActiveJob>,
    ) -> Result<(), String> {
        if recovered.is_empty() {
            return Ok(());
        }
        let test_ctx = lp::TestContext::capture();
        let mut to_enqueue: Vec<(ActiveJob, S::Body, S::Job)> = Vec::new();
        let mut to_commit_granted: Vec<(ActiveJob, Vec<u8>, Option<Value>)> = Vec::new();
        let mut to_unconfirmed: Vec<(String, String, Option<JobOutcomeHook>)> = Vec::new();
        let mut to_notify_released: Vec<(JobOutcomeHook, String)> = Vec::new();

        for job in recovered {
            if job.action_kind != S::ACTION_KIND {
                continue;
            }
            let parsed = self
                .inner
                .service
                .parse(&job.action)
                .ok()
                .filter(|b| self.inner.service.precheck(b).is_ok())
                .and_then(|b| {
                    self.inner
                        .service
                        .admit(&served.service, job.scope.as_deref(), &b)
                        .ok()
                        .map(|j| (b, j))
                });

            match (job.stage, parsed) {
                (JobStage::Queued, Some((body, admitted))) => {
                    if let Some(grant) =
                        self.inner
                            .service
                            .settled(&served.service, &body, &admitted)
                    {
                        let meta = self.inner.service.grant_metadata(&grant);
                        let bytes = self.inner.service.encode_grant(&grant);
                        to_commit_granted.push((job, bytes, meta));
                    } else {
                        to_enqueue.push((job, body, admitted));
                    }
                }
                (JobStage::Queued, None) => {
                    // Scope no longer served; never submitted, so leave NullifierStore untouched.
                    if let Some(hook) = job.outcome_hook {
                        to_notify_released.push((
                            hook,
                            "allocator restarted and scope is no longer served".to_owned(),
                        ));
                    }
                }
                (JobStage::Submitting | JobStage::Submitted, Some((body, admitted))) => {
                    if let Some(grant) =
                        self.inner
                            .service
                            .settled(&served.service, &body, &admitted)
                    {
                        let meta = self.inner.service.grant_metadata(&grant);
                        let bytes = self.inner.service.encode_grant(&grant);
                        to_commit_granted.push((job, bytes, meta));
                    } else {
                        to_unconfirmed.push((
                            job.job_id,
                            "allocator restarted while registration was in flight; it may still land"
                                .to_owned(),
                            job.outcome_hook,
                        ));
                    }
                }
                (JobStage::Submitting | JobStage::Submitted, None) => {
                    to_unconfirmed.push((
                        job.job_id,
                        "allocator restarted while registration was in flight; it may still land"
                            .to_owned(),
                        job.outcome_hook,
                    ));
                }
            }
        }

        let mut granted_hooks: Vec<(JobOutcomeHook, Option<Value>)> = Vec::new();
        let mut unconfirmed_hooks: Vec<(JobOutcomeHook, String)> = Vec::new();
        let spawn_worker = {
            let mut rt = lock(&self.inner.runtime);
            for (job, bytes, meta) in to_commit_granted {
                for key in &job.reserved_nullifiers {
                    let _ = rt.nullifiers.reserve(key);
                }
                rt.jobs
                    .record_terminal(job.job_id, TerminalJob::Granted(bytes));
                self.inner.stats.granted.fetch_add(1, Ordering::Relaxed);
                if let Some(hook) = job.outcome_hook {
                    granted_hooks.push((hook, meta));
                }
            }
            for (job_id, why, hook) in to_unconfirmed {
                rt.jobs
                    .record_terminal(job_id.clone(), TerminalJob::Unconfirmed(why.clone()));
                self.inner.stats.unconfirmed.fetch_add(1, Ordering::Relaxed);
                if let Some(hook) = hook {
                    rt.jobs.record_unconfirmed_hook(job_id, hook.clone());
                    unconfirmed_hooks.push((hook, why));
                }
            }
            for (job, body, admitted) in to_enqueue {
                let job_id = job.job_id.clone();
                let outcome_hook = job.outcome_hook.clone();
                rt.jobs.insert_queued(job)?;
                rt.queue.push_back(QueuedTask {
                    job_id,
                    served: Arc::clone(served),
                    body,
                    job: admitted,
                    outcome_hook,
                    test_ctx: test_ctx.clone(),
                });
            }
            rt.jobs.flush()?;
            if !rt.queue.is_empty() && !rt.worker_running {
                rt.worker_running = true;
                true
            } else {
                false
            }
        };
        for (hook, meta) in &granted_hooks {
            notify_outcome(
                S::NAME,
                S::DOMAIN,
                hook,
                AllocationOutcome::Granted,
                meta.as_ref(),
                None,
            );
        }
        for (hook, why) in &unconfirmed_hooks {
            notify_outcome(
                S::NAME,
                S::DOMAIN,
                hook,
                AllocationOutcome::Unconfirmed,
                None,
                Some(why),
            );
        }
        for (hook, why) in &to_notify_released {
            notify_outcome(
                S::NAME,
                S::DOMAIN,
                hook,
                AllocationOutcome::Released,
                None,
                Some(why),
            );
        }
        if spawn_worker {
            Inner::spawn_worker(Arc::clone(&self.inner));
        }
        Ok(())
    }

    pub fn handle_request(&self, buf: &[u8], peer_id: Option<&str>) -> Vec<u8> {
        let resp = match SponsorRequest::decode(buf) {
            Ok(req) => self.inner.dispatch(req, peer_id),
            Err(e) => {
                self.inner
                    .refused(String::new(), Refusal::Decode, format!("decode error: {e}"))
            }
        };
        resp.encode()
    }
}

impl<S: Service> Inner<S> {
    fn refused(&self, request_id: String, code: Refusal, message: String) -> SponsorResponse {
        self.stats.refused.fetch_add(1, Ordering::Relaxed);
        refused_response(request_id, code, message)
    }

    fn serve_worker_loop(self: Arc<Self>) {
        let inner = Arc::clone(&self);
        let handler: crate::live::Handler = Arc::new(move |req, peer_id| {
            let resp = match SponsorRequest::decode(req) {
                Ok(parsed) => inner.dispatch(parsed, peer_id),
                Err(e) => {
                    inner.refused(String::new(), Refusal::Decode, format!("decode error: {e}"))
                }
            };
            resp.encode()
        });
        worker_loop(S::NAME, S::CODEC, S::MAX_REQUEST_BYTES, &self.ads, &handler);
    }

    fn spawn_worker(inner: Arc<Self>) {
        let fallback = Arc::clone(&inner);
        if std::thread::Builder::new()
            .name(format!("{}-exec", S::NAME))
            .spawn(move || Self::run_worker(&inner))
            .is_err()
        {
            Self::run_worker(&fallback);
        }
    }

    fn run_worker(inner: &Arc<Self>) {
        loop {
            let prep = {
                let mut rt = lock(&inner.runtime);
                let Some(task) = rt.queue.pop_front() else {
                    rt.worker_running = false;
                    inner.runtime_cv.notify_all();
                    return;
                };
                match rt.jobs.mark_submitting(&task.job_id) {
                    Ok(Some(keys)) => {
                        let mut committed: Vec<String> = Vec::new();
                        let mut store_err = None;
                        for key in keys {
                            match rt.nullifiers.reserve(&key) {
                                Ok(true) => committed.push(key),
                                Ok(false) => {}
                                Err(e) => {
                                    store_err = Some(e);
                                    break;
                                }
                            }
                        }
                        if let Some(e) = store_err {
                            for key in &committed {
                                let _ = rt.nullifiers.release(key);
                            }
                            Err((task, format!("nullifier store: {e}")))
                        } else {
                            Ok(Some(task))
                        }
                    }
                    Ok(None) => Ok(None),
                    Err(e) => Err((task, format!("job store: {e}"))),
                }
            };

            let task = match prep {
                Ok(Some(task)) => task,
                Ok(None) => continue,
                Err((task, msg)) => {
                    let _test_guard = task.test_ctx.enter();
                    if let Some(hook) = &task.outcome_hook {
                        notify_outcome(
                            S::NAME,
                            S::DOMAIN,
                            hook,
                            AllocationOutcome::Released,
                            None,
                            Some(&msg),
                        );
                    }
                    let mut rt = lock(&inner.runtime);
                    rt.jobs.finish(&task.job_id, TerminalJob::NotSubmitted(msg));
                    inner.stats.not_submitted.fetch_add(1, Ordering::Relaxed);
                    inner.runtime_cv.notify_all();
                    continue;
                }
            };

            let _test_guard = task.test_ctx.enter();
            let job_id = task.job_id.clone();
            let exec_result = inner.service.execute_with_progress(
                &task.served.service,
                &task.body,
                &task.job,
                task.served.confirm_budget_s,
                &mut |tx_hash| {
                    lock(&inner.runtime).jobs.mark_submitted(&job_id, tx_hash);
                },
            );

            match exec_result {
                Ok(grant) => {
                    let bytes = inner.service.encode_grant(&grant);
                    if let Some(hook) = &task.outcome_hook {
                        let meta = inner.service.grant_metadata(&grant);
                        notify_outcome(
                            S::NAME,
                            S::DOMAIN,
                            hook,
                            AllocationOutcome::Granted,
                            meta.as_ref(),
                            None,
                        );
                    }
                    let mut rt = lock(&inner.runtime);
                    rt.jobs.finish(&task.job_id, TerminalJob::Granted(bytes));
                    inner.stats.granted.fetch_add(1, Ordering::Relaxed);
                    inner.runtime_cv.notify_all();
                }
                Err(ExecError::NotSubmitted(why)) => {
                    let note = {
                        let mut rt = lock(&inner.runtime);
                        rt.jobs
                            .active_reserved_nullifiers(&task.job_id)
                            .into_iter()
                            .fold(String::new(), |mut acc, key| {
                                if let Err(e) = rt.nullifiers.release(&key) {
                                    acc = format!("; nullifier store: {e}");
                                }
                                acc
                            })
                    };
                    let msg = format!("{why}{note}");
                    if let Some(hook) = &task.outcome_hook {
                        notify_outcome(
                            S::NAME,
                            S::DOMAIN,
                            hook,
                            AllocationOutcome::Released,
                            None,
                            Some(&msg),
                        );
                    }
                    let mut rt = lock(&inner.runtime);
                    rt.jobs.finish(&task.job_id, TerminalJob::NotSubmitted(msg));
                    inner.stats.not_submitted.fetch_add(1, Ordering::Relaxed);
                    inner.runtime_cv.notify_all();
                }
                Err(ExecError::Unconfirmed(why)) => {
                    if let Some(hook) = &task.outcome_hook {
                        notify_outcome(
                            S::NAME,
                            S::DOMAIN,
                            hook,
                            AllocationOutcome::Unconfirmed,
                            None,
                            Some(&why),
                        );
                    }
                    let mut rt = lock(&inner.runtime);
                    rt.jobs.finish(&task.job_id, TerminalJob::Unconfirmed(why));
                    if let Some(hook) = task.outcome_hook {
                        rt.jobs.record_unconfirmed_hook(task.job_id, hook);
                    }
                    inner.stats.unconfirmed.fetch_add(1, Ordering::Relaxed);
                    inner.runtime_cv.notify_all();
                }
            }
        }
    }

    fn dispatch(self: &Arc<Self>, req: SponsorRequest, peer_id: Option<&str>) -> SponsorResponse {
        if let Some(query_job_id) = req.query_job_id.clone() {
            return self.handle_query_status(req, &query_job_id);
        }
        self.handle_submit(req, peer_id)
    }

    fn settled_grant_for(
        &self,
        served: &Served<S::Cfg>,
        scope: Option<&str>,
        action: &[u8],
    ) -> Option<(Vec<u8>, Option<Value>)> {
        if action.is_empty() {
            return None;
        }
        let body = self.service.parse(action).ok()?;
        self.service.precheck(&body).ok()?;
        let job = self.service.admit(&served.service, scope, &body).ok()?;
        let grant = self.service.settled(&served.service, &body, &job)?;
        let meta = self.service.grant_metadata(&grant);
        Some((self.service.encode_grant(&grant), meta))
    }

    fn handle_query_status(&self, req: SponsorRequest, query_job_id: &str) -> SponsorResponse {
        let request_id = req.request_id;
        if req.action_kind != S::ACTION_KIND {
            return self.refused(
                request_id,
                Refusal::ScopeNotServed,
                format!("action kind not served: {}", req.action_kind),
            );
        }
        let trimmed = query_job_id.trim();
        if trimmed.is_empty() {
            return self.refused(
                request_id,
                Refusal::Invalid,
                "query_job_id must not be empty".to_owned(),
            );
        }

        let served = lock(&self.served).as_ref().map(Arc::clone);
        let current = lock(&self.runtime).jobs.lookup(trimmed);
        match current {
            LookupJob::Active { stage, tx_hash } => {
                accepted_response(request_id, trimmed.to_owned(), stage, tx_hash)
            }
            LookupJob::Terminal(TerminalJob::Granted(bytes)) => terminal_response(
                request_id,
                Some(trimmed.to_owned()),
                TerminalJob::Granted(bytes),
            ),
            LookupJob::Terminal(TerminalJob::NotSubmitted(why)) => terminal_response(
                request_id,
                Some(trimmed.to_owned()),
                TerminalJob::NotSubmitted(why),
            ),
            LookupJob::Terminal(TerminalJob::Unconfirmed(why)) => {
                if let Some(served) = &served {
                    if let Some((bytes, meta)) =
                        self.settled_grant_for(served, req.scope.as_deref(), &req.action)
                    {
                        let hook = {
                            let mut rt = lock(&self.runtime);
                            let hook = rt.jobs.take_unconfirmed_hook(trimmed);
                            rt.jobs.record_terminal(
                                trimmed.to_owned(),
                                TerminalJob::Granted(bytes.clone()),
                            );
                            self.stats.granted.fetch_add(1, Ordering::Relaxed);
                            hook
                        };
                        if let Some(hook) = hook {
                            notify_outcome(
                                S::NAME,
                                S::DOMAIN,
                                &hook,
                                AllocationOutcome::Granted,
                                meta.as_ref(),
                                None,
                            );
                        }
                        return terminal_response(
                            request_id,
                            Some(trimmed.to_owned()),
                            TerminalJob::Granted(bytes),
                        );
                    }
                }
                terminal_response(
                    request_id,
                    Some(trimmed.to_owned()),
                    TerminalJob::Unconfirmed(why),
                )
            }
            LookupJob::Unknown => {
                let Some(served) = &served else {
                    return self.refused(
                        request_id,
                        Refusal::Unconfigured,
                        "service not configured".to_owned(),
                    );
                };
                if let Some((bytes, _)) =
                    self.settled_grant_for(served, req.scope.as_deref(), &req.action)
                {
                    lock(&self.runtime)
                        .jobs
                        .record_terminal(trimmed.to_owned(), TerminalJob::Granted(bytes.clone()));
                    return terminal_response(
                        request_id,
                        Some(trimmed.to_owned()),
                        TerminalJob::Granted(bytes),
                    );
                }
                SponsorResponse {
                    request_id,
                    status: Status::NotSubmitted,
                    message: Some(format!("unknown job: {trimmed}")),
                    code: Some(UNKNOWN_JOB_CODE.to_owned()),
                    job_id: Some(trimmed.to_owned()),
                    ..Default::default()
                }
            }
        }
    }

    fn await_job(&self, request_id: String, job_id: &str) -> SponsorResponse {
        let mut rt = lock(&self.runtime);
        loop {
            match rt.jobs.lookup(job_id) {
                LookupJob::Active { .. } => {
                    rt = self.runtime_cv.wait(rt).unwrap_or_else(|e| e.into_inner());
                }
                LookupJob::Terminal(done) => {
                    return terminal_response(request_id, None, done);
                }
                LookupJob::Unknown => {
                    return SponsorResponse {
                        request_id,
                        status: Status::Unconfirmed,
                        message: Some("job state lost while awaiting completion".to_owned()),
                        ..Default::default()
                    };
                }
            }
        }
    }

    fn handle_submit(
        self: &Arc<Self>,
        req: SponsorRequest,
        peer_id: Option<&str>,
    ) -> SponsorResponse {
        if req.action_kind != S::ACTION_KIND {
            return self.refused(
                req.request_id,
                Refusal::ScopeNotServed,
                format!("action kind not served: {}", req.action_kind),
            );
        }
        let body = match self.service.parse(&req.action) {
            Ok(b) => b,
            Err(why) => return self.refused(req.request_id, Refusal::Invalid, why),
        };
        if let Err(why) = self.service.precheck(&body) {
            return self.refused(req.request_id, Refusal::Invalid, why);
        }

        let Some(served) = lock(&self.served).as_ref().map(Arc::clone) else {
            return self.refused(
                req.request_id,
                Refusal::Unconfigured,
                "service not configured".to_owned(),
            );
        };
        let cfg = &served.service;

        let job = match self.service.admit(cfg, req.scope.as_deref(), &body) {
            Ok(j) => j,
            Err(d) => return self.refused(req.request_id, d.code, d.message),
        };

        let auth_type = String::from_utf8_lossy(&req.authentication_type);
        let mut verified_nullifier: Option<(String, Spend)> = None;
        let mut outcome_hook: Option<JobOutcomeHook> = None;

        if !served.auth_verifiers.is_empty() {
            let Some(entry) = served.auth_verifiers.get(auth_type.as_ref()) else {
                return self.refused(
                    req.request_id,
                    Refusal::AuthTypeNotServed,
                    format!("unsupported authentication_type: '{auth_type}'"),
                );
            };
            let verifier = || match &entry.module {
                Some(module) => format!("auth verifier {module}"),
                None => format!("auth vector {auth_type}"),
            };
            let payload_hex = hex::encode(&req.authentication_payload);
            let action_hex = hex::encode(req.action_digest());
            let verdict = match &entry.module {
                Some(module) => ask_verifier(
                    module,
                    &VerifyRequestRef {
                        auth_type: &auth_type,
                        payload_hex: &payload_hex,
                        domain: S::DOMAIN,
                        action_hex: &action_hex,
                        config: entry.config.as_ref(),
                        peer_id,
                    },
                ),
                None => auth_vector::verify_flow(
                    &self.vectors,
                    &VerifyRequest {
                        auth_type: auth_type.to_string(),
                        payload_hex,
                        domain: S::DOMAIN.to_owned(),
                        action_hex: action_hex.clone(),
                        config: entry.config.clone(),
                        peer_id: peer_id.map(str::to_owned),
                    },
                ),
            };
            let verdict = match verdict {
                Ok(v) => v,
                Err(e) => {
                    return self.refused(
                        req.request_id,
                        Refusal::Verifier,
                        format!("{}: {e}", verifier()),
                    )
                }
            };
            if !verdict.ok {
                let reason = verdict
                    .reason
                    .unwrap_or_else(|| "verifier rejected the request".to_owned());
                return self.refused(req.request_id, Refusal::AuthRejected, reason);
            }
            if verdict.max_uses == Some(0) {
                return self.refused(
                    req.request_id,
                    Refusal::Verifier,
                    format!("{}: max_uses must be >= 1", verifier()),
                );
            }
            let validated_nul = match verdict.nullifier {
                Some(nul) => {
                    let nul = nul.trim().to_lowercase();
                    if nul.is_empty()
                        || nul.chars().any(|c| {
                            c.is_whitespace() || c.is_control() || c == USE_MARK || c == TIE_MARK
                        })
                    {
                        return self.refused(
                            req.request_id,
                            Refusal::Verifier,
                            format!("{}: malformed nullifier", verifier()),
                        );
                    }
                    Some(nul)
                }
                None => None,
            };
            if entry.notify_outcome {
                if let Some(module) = entry.module.as_ref() {
                    outcome_hook = Some(JobOutcomeHook {
                        module: module.clone(),
                        auth_type: auth_type.to_string(),
                        scope: self.service.scope(&job).to_owned(),
                        action_hex,
                        nullifier: validated_nul.clone(),
                        identity: verdict.identity,
                        scheme: verdict.scheme,
                    });
                }
            }
            if let Some(nul) = validated_nul {
                let base =
                    auth_vector::namespaced_nullifier(self.service.scope(&job), &auth_type, &nul);
                let spend = self.service.spend(cfg, &body, &job);
                let effective_spend = Spend {
                    uses: verdict.max_uses.unwrap_or_else(|| spend.uses.max(1)),
                    tie: if verdict.max_uses.is_some_and(|u| u > 1) {
                        None
                    } else {
                        spend.tie
                    },
                };
                verified_nullifier = Some((base, effective_spend));
            }
        }

        let job_id = req.job_id();
        let request_id = req.request_id.clone();

        // Pre-check whether a permanently spent nullifier is already settled on-chain outside the
        // runtime lock before attempting to reserve a fresh slot.
        let need_settled_check = {
            let rt = lock(&self.runtime);
            if let Some((base, spend)) = &verified_nullifier {
                let tie_prefix = format!("{base}{TIE_MARK}");
                let tied = rt
                    .nullifiers
                    .suffix_of(&tie_prefix)
                    .or_else(|| rt.jobs.suffix_of(&tie_prefix));
                if let (Some(want), Some(tied)) = (&spend.tie, tied) {
                    if tied != want {
                        return self.refused(
                            request_id,
                            Refusal::CredentialUsed,
                            format!("credential already used for {tied}: {base}"),
                        );
                    }
                }
                match rt.jobs.lookup(&job_id) {
                    LookupJob::Active { stage, tx_hash } => {
                        drop(rt);
                        return if req.async_submit {
                            accepted_response(request_id, job_id, stage, tx_hash)
                        } else {
                            self.await_job(request_id, &job_id)
                        };
                    }
                    LookupJob::Terminal(TerminalJob::Granted(bytes)) => {
                        return terminal_response(
                            request_id,
                            req.async_submit.then_some(job_id),
                            TerminalJob::Granted(bytes),
                        );
                    }
                    LookupJob::Terminal(_) | LookupJob::Unknown => {}
                }
                (0..spend.uses.max(1)).any(|k| {
                    let key = use_key(base, k);
                    rt.nullifiers.is_spent(&key) || rt.jobs.is_reserved(&key)
                })
            } else {
                match rt.jobs.lookup(&job_id) {
                    LookupJob::Active { stage, tx_hash } => {
                        drop(rt);
                        return if req.async_submit {
                            accepted_response(request_id, job_id, stage, tx_hash)
                        } else {
                            self.await_job(request_id, &job_id)
                        };
                    }
                    LookupJob::Terminal(TerminalJob::Granted(bytes)) => {
                        return terminal_response(
                            request_id,
                            req.async_submit.then_some(job_id),
                            TerminalJob::Granted(bytes),
                        );
                    }
                    LookupJob::Terminal(_) | LookupJob::Unknown => false,
                }
            }
        };

        if need_settled_check {
            if let Some(grant) = self.service.settled(cfg, &body, &job) {
                self.stats.granted.fetch_add(1, Ordering::Relaxed);
                let bytes = self.service.encode_grant(&grant);
                return terminal_response(
                    request_id,
                    req.async_submit.then_some(job_id),
                    TerminalJob::Granted(bytes),
                );
            }
        }

        let spawn_worker = {
            let mut rt = lock(&self.runtime);
            match rt.jobs.lookup(&job_id) {
                LookupJob::Active { stage, tx_hash } => {
                    drop(rt);
                    return if req.async_submit {
                        accepted_response(request_id, job_id, stage, tx_hash)
                    } else {
                        self.await_job(request_id, &job_id)
                    };
                }
                LookupJob::Terminal(TerminalJob::Granted(bytes)) => {
                    return terminal_response(
                        request_id,
                        req.async_submit.then_some(job_id),
                        TerminalJob::Granted(bytes),
                    );
                }
                LookupJob::Terminal(_) | LookupJob::Unknown => {}
            }

            let mut reserved: Vec<String> = Vec::new();
            if let Some((base, spend)) = verified_nullifier {
                let tie_prefix = format!("{base}{TIE_MARK}");
                let tied = rt
                    .nullifiers
                    .suffix_of(&tie_prefix)
                    .or_else(|| rt.jobs.suffix_of(&tie_prefix))
                    .map(str::to_owned);
                if let (Some(want), Some(tied)) = (&spend.tie, &tied) {
                    if tied != want {
                        return self.refused(
                            request_id,
                            Refusal::CredentialUsed,
                            format!("credential already used for {tied}: {base}"),
                        );
                    }
                }
                let mut free = None;
                for k in 0..spend.uses.max(1) {
                    let key = use_key(&base, k);
                    if !rt.nullifiers.is_spent(&key) && !rt.jobs.is_reserved(&key) {
                        free = Some(key.into_owned());
                        break;
                    }
                }
                let Some(key) = free else {
                    return self.refused(
                        request_id,
                        Refusal::CredentialUsed,
                        format!("credential already used: {base}"),
                    );
                };
                reserved.push(key);
                if let (Some(want), None) = (spend.tie, tied) {
                    reserved.push(format!("{tie_prefix}{want}"));
                }
            }

            if rt.jobs.active_count() >= served.max_exec_queue {
                let msg = format!(
                    "allocator busy: execution queue full ({} in flight); try again later",
                    served.max_exec_queue
                );
                self.stats.not_submitted.fetch_add(1, Ordering::Relaxed);
                drop(rt);
                if let Some(hook) = &outcome_hook {
                    notify_outcome(
                        S::NAME,
                        S::DOMAIN,
                        hook,
                        AllocationOutcome::Released,
                        None,
                        Some(&msg),
                    );
                }
                return SponsorResponse {
                    request_id,
                    status: Status::NotSubmitted,
                    message: Some(msg),
                    code: req.async_submit.then(|| QUEUE_FULL_CODE.to_owned()),
                    ..Default::default()
                };
            }

            let active = ActiveJob {
                job_id: job_id.clone(),
                scope: req.scope,
                action_kind: req.action_kind,
                action: req.action,
                reserved_nullifiers: reserved,
                stage: JobStage::Queued,
                tx_hash: None,
                outcome_hook: outcome_hook.clone(),
            };
            if let Err(e) = rt.jobs.insert_queued(active) {
                let msg = format!("job store: {e}");
                drop(rt);
                if let Some(hook) = &outcome_hook {
                    notify_outcome(
                        S::NAME,
                        S::DOMAIN,
                        hook,
                        AllocationOutcome::Released,
                        None,
                        Some(&msg),
                    );
                }
                return self.refused(request_id, Refusal::Store, msg);
            }
            rt.queue.push_back(QueuedTask {
                job_id: job_id.clone(),
                served,
                body,
                job,
                outcome_hook,
                test_ctx: lp::TestContext::capture(),
            });
            if !rt.worker_running {
                rt.worker_running = true;
                true
            } else {
                false
            }
        };

        if spawn_worker {
            Self::spawn_worker(Arc::clone(self));
        }

        if req.async_submit {
            accepted_response(request_id, job_id, JobStage::Queued, None)
        } else {
            self.await_job(request_id, &job_id)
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
            .map_err(|e| ExecError::Unconfirmed(e.into_message()))?;
            match reply.get("error").and_then(Value::as_str) {
                Some(why) => Err(ExecError::NotSubmitted(why.to_string())),
                None => Ok(reply),
            }
        }

        fn execute_with_progress(
            &self,
            cfg: &String,
            what: &String,
            job: &String,
            confirm_budget_s: u64,
            on_submitted: &mut dyn FnMut(&str),
        ) -> Result<Value, ExecError> {
            if let Some(tx) = what.strip_prefix("tx:") {
                on_submitted(tx);
            }
            self.execute(cfg, what, job, confirm_budget_s)
        }

        fn encode_grant(&self, grant: &Value) -> Vec<u8> {
            grant.to_string().into_bytes()
        }

        fn grant_metadata(&self, grant: &Value) -> Option<Value> {
            Some(grant.clone())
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
            async_submit: false,
            query_job_id: None,
        }
    }

    fn async_request(id: &str, auth_type: &str, what: &str) -> SponsorRequest {
        SponsorRequest {
            async_submit: true,
            ..request(id, auth_type, what)
        }
    }

    fn status_query(id: &str, job_id: &str, what: &str) -> SponsorRequest {
        SponsorRequest {
            request_id: id.into(),
            action_kind: Toy::ACTION_KIND.into(),
            action: what.as_bytes().to_vec(),
            query_job_id: Some(job_id.into()),
            ..Default::default()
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
        let _ = std::fs::remove_file(format!("{}.jobs", p.display()));
        p.to_string_lossy().into_owned()
    }

    fn cleanup_store(store: &str) {
        let _ = std::fs::remove_file(store);
        let _ = std::fs::remove_file(format!("{store}.jobs"));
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

        *lock(&e.inner.ads.wanted) = Some(spec("mid"));
        *lock(&e.inner.ads.placed) = Some(spec("old"));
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
            let placed = adv.reconcile(&worker_engine.inner.ads, Toy::CODEC, false, 1);
            (adv, placed)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the worker is inside its libp2p call");

        let mut state = ServeState {
            mounted: true,
            started: true,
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
        assert_eq!(*lock(&e.inner.ads.placed), Some(spec("mid")));
        scripted_libp2p(|| 1);
        adv.tick(&e.inner.ads, Toy::CODEC).unwrap();
        assert_eq!(*lock(&e.inner.ads.placed), Some(wish));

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
                .authoriser(auth_vectors::authoriser::Allowlist)
                .authoriser(auth_vectors::authoriser::Voucher),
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
        let from = |id: &str, auth_type: &str, peer: &str, what: &str| {
            let frame = e.handle_request(&request(id, auth_type, what).encode(), Some(peer));
            SponsorResponse::decode(&frame).unwrap()
        };
        assert_eq!(
            grant(&from("r1", "peer-any", PEER, "x1")),
            json!({ "landed": true })
        );
        assert_eq!(
            refusal(&from("r2", "peer-any", PEER, "x2")).0,
            "credential_used"
        );
        assert_eq!(
            grant(&from("r3", "peer-allowlist", PEER, "x3")),
            json!({ "landed": true })
        );
        let off_the_list = from("r4", "peer-allowlist", OTHER_PEER, "x4");
        let (code, why) = refusal(&off_the_list);
        assert_eq!(code, "auth_rejected");
        assert!(why.starts_with("peer not allowlisted: "), "{why}");
        let no_peer = e.handle_request(&request("r5", "peer-any", "x5").encode(), None);
        let no_peer = SponsorResponse::decode(&no_peer).unwrap();
        let (code, why) = refusal(&no_peer);
        assert_eq!(code, "verifier");
        assert!(why.starts_with("auth vector peer-any: "), "{why}");
        assert_eq!(lp::fake::methods(), ["mountProtocol", "submit", "submit"]);
        lp::fake::clear();
        cleanup_store(&store);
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
        cleanup_store(&store);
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
        cleanup_store(&store);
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
        assert_eq!(refusal(&ask(&e, "r4", "t", "lost2")).0, "credential_used");
        lp::fake::clear();
        cleanup_store(&store);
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
        cleanup_store(&store);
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
        cleanup_store(&store);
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
        cleanup_store(&store);
    }

    #[test]
    fn async_submit_returns_accepted_at_once_and_query_status_tracks_progress_to_grant() {
        let store = tmp("async-two-phase");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let entered_tx = Mutex::new(entered_tx);
        let release_rx = Mutex::new(release_rx);
        lp::fake::install_sync(move |_, m, a| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "async1" })),
            "submit" => {
                let _ = entered_tx.lock().unwrap().send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
                Ok(json!({ "landed": a[0] }))
            }
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        });
        let e = vector_engine(&store);

        let req = async_request("sub-1", "t", "tx:0xabc123");
        let expected_job_id = req.job_id();
        let t0 = Instant::now();
        let accepted = send(&e, &req);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "async submit blocked for {:?}",
            t0.elapsed()
        );
        assert_eq!(accepted.status, Status::Accepted);
        assert_eq!(accepted.job_id.as_deref(), Some(expected_job_id.as_str()));
        assert_eq!(accepted.poll_after_ms, Some(DEFAULT_POLL_AFTER_MS));

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker entered execute_with_progress");

        // Idempotent retry of the exact same request while in flight returns Accepted
        // rather than failing with credential_used.
        let retry = send(&e, &async_request("sub-retry", "t", "tx:0xabc123"));
        assert_eq!(retry.status, Status::Accepted);
        assert_eq!(retry.job_id.as_deref(), Some(expected_job_id.as_str()));

        let mid = send(&e, &status_query("poll-1", &expected_job_id, "tx:0xabc123"));
        assert_eq!(mid.status, Status::Accepted);
        assert_eq!(mid.stage.as_deref(), Some("submitted"));
        assert_eq!(mid.tx_hash.as_deref(), Some("0xabc123"));

        let _ = release_tx.send(());
        e.wait_idle();

        let done = send(&e, &status_query("poll-2", &expected_job_id, "tx:0xabc123"));
        assert_eq!(grant(&done), json!({ "landed": "tx:0xabc123" }));

        // Re-submitting after completion is also idempotent for the same job_id.
        let post_done = send(&e, &async_request("sub-after", "t", "tx:0xabc123"));
        assert_eq!(grant(&post_done), json!({ "landed": "tx:0xabc123" }));

        // Using the same one-time credential for a DIFFERENT action is refused.
        let other = send(&e, &async_request("sub-other", "t", "different-action"));
        assert_eq!(refusal(&other).0, "credential_used");

        lp::fake::clear();
        cleanup_store(&store);
    }

    #[test]
    fn restart_while_queued_recovers_job_without_burning_credential() {
        let store = tmp("restart-queued");
        let nul = auth_vector::namespaced_nullifier(SCOPE, "t", "q1");
        let req = async_request("sub-q", "t", "queued-before-crash");
        let job_id = req.job_id();

        // Seed a persisted Queued job directly in the journal (simulating a crash right after
        // Status::Accepted was returned, before the worker committed to NullifierStore).
        {
            let mut jobs = JobStore::default();
            assert!(jobs.open(&store).unwrap().is_empty());
            jobs.insert_queued(ActiveJob {
                job_id: job_id.clone(),
                scope: None,
                action_kind: Toy::ACTION_KIND.into(),
                action: req.action.clone(),
                reserved_nullifiers: vec![nul.clone()],
                stage: JobStage::Queued,
                tx_hash: None,
                outcome_hook: None,
            })
            .unwrap();
        }
        // NullifierStore itself has NOT burned the credential yet.
        assert!(!crate::nullifiers::load_nullifiers(&store)
            .unwrap()
            .contains(&nul));

        // Fresh Engine comes up on the same path, recovers the Queued job, and executes it.
        lp::fake::install_sync(|_, m, a| match m {
            "submit" => Ok(json!({ "recovered": a[0] })),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        });
        let restarted = vector_engine(&store);
        restarted.wait_idle();

        let polled = send(
            &restarted,
            &status_query("poll-recovered", &job_id, "queued-before-crash"),
        );
        assert_eq!(
            grant(&polled),
            json!({ "recovered": "queued-before-crash" })
        );
        assert!(crate::nullifiers::load_nullifiers(&store)
            .unwrap()
            .contains(&nul));

        lp::fake::clear();
        cleanup_store(&store);
    }

    #[test]
    fn restart_when_queued_scope_is_dropped_releases_reservation_without_burning_credential() {
        let store = tmp("restart-dropped-scope");
        let nul = auth_vector::namespaced_nullifier("old-scope", "t", "q2");

        {
            let mut jobs = JobStore::default();
            assert!(jobs.open(&store).unwrap().is_empty());
            jobs.insert_queued(ActiveJob {
                job_id: "dead-job".into(),
                scope: Some("old-scope".into()),
                action_kind: Toy::ACTION_KIND.into(),
                action: b"orphan".to_vec(),
                reserved_nullifiers: vec![nul.clone()],
                stage: JobStage::Queued,
                tx_hash: None,
                outcome_hook: None,
            })
            .unwrap();
        }

        lp::fake::install_sync(|_, m, _| match m {
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        });
        let restarted = vector_engine(&store);
        restarted.wait_idle();

        assert!(!crate::nullifiers::load_nullifiers(&store)
            .unwrap()
            .contains(&nul));
        assert!(!std::path::Path::new(&format!("{store}.jobs")).exists());

        lp::fake::clear();
        cleanup_store(&store);
    }

    #[test]
    fn notify_outcome_validates_config_and_delivers_lifecycle_hooks() {
        let e = peer_engine();
        let bad_type = serve(
            &e,
            &json!({
                "scope": SCOPE,
                "advertise": false,
                "authVerifiers": { "t": { "module": "ver", "notifyOutcome": "yes" } },
            }),
        )
        .unwrap_err();
        assert!(
            bad_type.contains("notifyOutcome must be a boolean"),
            "{bad_type}"
        );

        let no_mod = serve(
            &e,
            &json!({
                "scope": SCOPE,
                "advertise": false,
                "authVerifiers": { "peer-any": { "notifyOutcome": true } },
            }),
        )
        .unwrap_err();
        assert!(
            no_mod.contains("notifyOutcome requires an external module"),
            "{no_mod}"
        );

        let store = tmp("outcome-hooks");
        let events: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let ev = Arc::clone(&events);
        lp::fake::install(Box::new(move |target, m, a| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({
                "ok": true,
                "nullifier": "n1",
                "identity": "id-1",
                "scheme": "invite",
            })),
            auth_vector::OUTCOME_METHOD => {
                let note: Value = serde_json::from_str(a[0].as_str().unwrap()).unwrap();
                ev.lock().unwrap().push((target.to_owned(), note));
                Err("hook receiver down".into())
            }
            "submit" if a[0] == "fail-not-sub" => Ok(json!({ "error": "nope" })),
            "submit" if a[0] == "fail-unconf" => Err("tx lost".into()),
            "submit" => Ok(json!({ "landed": a[0] })),
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));

        let e = engine();
        let _ = serve(
            &e,
            &json!({
                "scope": SCOPE,
                "advertise": false,
                "consumedNullifiersPath": store,
                "authVerifiers": {
                    "t": { "module": "hook_mod", "notifyOutcome": true }
                },
            }),
        );

        // NotSubmitted -> Released hook; hook IPC failure must NOT affect client response.
        let r1 = ask(&e, "r1", "t", "fail-not-sub");
        assert_eq!(r1.status, Status::NotSubmitted);

        // Granted -> Granted hook with grant metadata.
        let r2 = ask(&e, "r2", "t", "ok-item");
        assert_eq!(grant(&r2), json!({ "landed": "ok-item" }));

        // Cached settled() -> NO outcome hook fired.
        let r3 = ask(&e, "r3", "t", "done-before");
        assert_eq!(grant(&r3), json!("settled"));

        let recorded = events.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[0].0, "hook_mod");
        assert_eq!(recorded[0].1["outcome"], "released");
        assert_eq!(recorded[0].1["nullifier"], "n1");
        assert_eq!(recorded[0].1["identity"], "id-1");
        assert_eq!(recorded[0].1["scheme"], "invite");
        assert_eq!(recorded[0].1["scope"], SCOPE);
        assert_eq!(recorded[0].1["domain"], Toy::DOMAIN);
        assert_eq!(recorded[0].1["reason"], "nope");
        assert!(recorded[0].1.get("grant").is_none());

        assert_eq!(recorded[1].0, "hook_mod");
        assert_eq!(recorded[1].1["outcome"], "granted");
        assert_eq!(recorded[1].1["grant"], json!({ "landed": "ok-item" }));
        assert!(recorded[1].1.get("reason").is_none());

        // Unconfirmed -> Unconfirmed hook (fresh nullifier), and later QueryStatus upgrade to
        // settled() fires Granted once without re-firing on subsequent QueryStatus polls.
        events.lock().unwrap().clear();
        let ev2 = Arc::clone(&events);
        lp::fake::install(Box::new(move |target, m, a| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "n2" })),
            auth_vector::OUTCOME_METHOD => {
                let note: Value = serde_json::from_str(a[0].as_str().unwrap()).unwrap();
                ev2.lock().unwrap().push((target.to_owned(), note));
                Ok(json!({ "ok": true }))
            }
            "submit" => Err("tx lost".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let unconf_req = async_request("r4", "t", "done-before-after-unconf");
        let unconf_job_id = unconf_req.job_id();
        let r4 = send(&e, &unconf_req);
        assert_eq!(r4.status, Status::Accepted);
        e.wait_idle();

        let polled_unconf = send(
            &e,
            &status_query("poll-u1", &unconf_job_id, "done-before-after-unconf"),
        );
        assert_eq!(polled_unconf.status, Status::Unconfirmed);
        let recorded = events.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].1["outcome"], "unconfirmed");
        assert!(recorded[0].1["reason"]
            .as_str()
            .unwrap()
            .contains("tx lost"));

        // Once settled() recognizes the action ("done-before"), QueryStatus upgrades to Granted
        // and delivers a single Granted outcome notification.
        let upgraded = send(&e, &status_query("poll-u2", &unconf_job_id, "done-before"));
        assert_eq!(grant(&upgraded), json!("settled"));
        let upgraded_again = send(&e, &status_query("poll-u3", &unconf_job_id, "done-before"));
        assert_eq!(grant(&upgraded_again), json!("settled"));
        let recorded = events.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[1].1["outcome"], "granted");
        assert_eq!(recorded[1].1["grant"], json!("settled"));

        lp::fake::clear();
        cleanup_store(&store);
    }

    #[test]
    fn queue_full_after_verify_notifies_released() {
        let store = tmp("hook-queue-full");
        lp::fake::install(Box::new(|_, m, _| match m {
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = engine();
        let _ = serve(
            &e,
            &json!({
                "scope": SCOPE,
                "advertise": false,
                "maxQueueDepth": 1,
                "consumedNullifiersPath": store,
                "authVerifiers": {
                    "t": { "module": "hook_mod", "notifyOutcome": true }
                },
            }),
        );

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let blocker_engine = Arc::clone(&e);
        let blocker = std::thread::spawn(move || {
            lp::fake::install(Box::new(move |_, m, _| match m {
                auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "q1" })),
                auth_vector::OUTCOME_METHOD => Ok(json!({ "ok": true })),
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

        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(e.status()["inFlight"], 1);

        let hook_notes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let hn = Arc::clone(&hook_notes);
        lp::fake::install(Box::new(move |_, m, a| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true, "nullifier": "q2" })),
            auth_vector::OUTCOME_METHOD => {
                hn.lock()
                    .unwrap()
                    .push(serde_json::from_str(a[0].as_str().unwrap()).unwrap());
                Ok(json!({ "ok": true }))
            }
            m => Err(format!("unscripted {m}")),
        }));
        let busy = ask(&e, "r2", "t", "burst");
        assert_eq!(busy.status, Status::NotSubmitted);
        let notes = hook_notes.lock().unwrap().clone();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0]["outcome"], "released");
        assert_eq!(notes[0]["nullifier"], "q2");
        assert!(notes[0]["reason"].as_str().unwrap().contains("queue full"));

        let _ = release_tx.send(());
        assert_eq!(
            grant(&blocker.join().unwrap()),
            json!({ "landed": "first" })
        );
        assert_eq!(e.status()["inFlight"], 0);
        lp::fake::clear();
        cleanup_store(&store);
    }

    #[test]
    fn verdict_max_uses_supports_multi_claimant_vouchers_and_rejects_zero() {
        let store = tmp("max-uses");
        lp::fake::install(Box::new(|_, m, _| match m {
            auth_vector::VERIFY_METHOD => {
                Ok(json!({ "ok": true, "nullifier": "v0", "max_uses": 0 }))
            }
            "mountProtocol" => Err("refused in test".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let e = vector_engine(&store);
        let resp = ask(&e, "r0", "t", "x");
        let (code, why) = refusal(&resp);
        assert_eq!(code, "verifier");
        assert!(why.contains("max_uses must be >= 1"), "{why}");

        // Multi-use voucher (max_uses: 3) allows 3 distinct accounts without single-account tie,
        // and settled() deduplicates retries without burning another slot.
        lp::fake::install(Box::new(|_, m, a| match m {
            auth_vector::VERIFY_METHOD => {
                Ok(json!({ "ok": true, "nullifier": "v3", "max_uses": 3 }))
            }
            "submit" => Ok(json!({ "landed": a[0] })),
            m => Err(format!("unscripted {m}")),
        }));
        assert_eq!(
            grant(&ask(&e, "r1", "t", "acct:alice/1"))["landed"],
            "acct:alice/1"
        );
        assert_eq!(grant(&ask(&e, "r2", "t", "done-before")), json!("settled"));
        assert_eq!(
            grant(&ask(&e, "r3", "t", "acct:bob/1"))["landed"],
            "acct:bob/1"
        );
        assert_eq!(
            grant(&ask(&e, "r4", "t", "acct:carol/1"))["landed"],
            "acct:carol/1"
        );
        assert_eq!(
            refusal(&ask(&e, "r5", "t", "acct:dave/1")).0,
            "credential_used"
        );

        lp::fake::clear();
        cleanup_store(&store);
    }

    #[test]
    fn status_and_stop_reflect_live_state_and_support_clean_resume() {
        let e = engine();
        let initial = e.status();
        assert_eq!(initial["serving"], false);
        assert_eq!(initial["mounted"], false);
        assert_eq!(initial["scopes"], json!([]));
        assert_eq!(initial["authTypes"], json!([]));
        assert_eq!(initial["advertised"], false);
        assert_eq!(initial["advertisePending"], false);
        assert_eq!(initial["maxQueueDepth"], 0);
        assert_eq!(initial["confirmBudgetSec"], 0);
        assert!(initial.get("advertiseError").is_none());
        assert!(initial.get("lastAdvertisedAt").is_none());

        scripted_libp2p(|| 2);
        let mut state = ServeState {
            mounted: true,
            started: false,
        };
        let args = json!({
            "scope": SCOPE,
            "confirmBudgetSec": 42,
            "maxQueueDepth": 3,
            "authVerifiers": { "b": { "module": "m1" }, "a": { "module": "m2" } },
        });
        *lock(&e.inner.ads.wanted) = Some(spec("d1"));
        let mut reply = json!({});
        lock(&e.inner.ads.advertiser)
            .first(&e.inner.ads, Toy::CODEC, &mut reply, None)
            .unwrap();
        state.started = true;
        e.inner.mounted.store(true, Ordering::SeqCst);
        let _ = e.serve(&mut state, &args.to_string()).unwrap();

        let st = e.status();
        assert_eq!(st["serving"], true);
        assert_eq!(st["mounted"], true);
        assert_eq!(st["scopes"], json!([SCOPE]));
        assert_eq!(st["authTypes"], json!(["a", "b"]));
        assert_eq!(st["advertised"], true);
        assert_eq!(st["advertisedToPeers"], 2);
        assert_eq!(st["advertisePending"], true);
        assert_eq!(st["maxQueueDepth"], 3);
        assert_eq!(st["confirmBudgetSec"], 42);
        assert_eq!(st["lastAdvertisedAt"], json!(lp::fake::START_S));

        lp::fake::install(Box::new(|_, m, _| match m {
            auth_vector::VERIFY_METHOD => Ok(json!({ "ok": true })),
            "submit" => Ok(json!({ "ok": true })),
            "discoStopAdvertising" => Ok(json!(true)),
            m => Err(format!("unscripted {m}")),
        }));
        assert_eq!(grant(&ask(&e, "r1", "a", "x")), json!({ "ok": true }));
        assert_eq!(
            refusal(&ask(&e, "r2", "unknown", "x")).0,
            "auth_type_not_served"
        );
        let st = e.status();
        assert_eq!(st["counts"]["granted"], 1);
        assert_eq!(st["counts"]["refused"], 1);
        assert_eq!(st["counts"]["notSubmitted"], 0);
        assert_eq!(st["counts"]["unconfirmed"], 0);

        let stop_reply = e.stop().unwrap();
        assert_eq!(
            stop_reply,
            json!({ "stopped": true, "wasServing": true, "advertised": false })
        );
        assert!(lp::fake::methods().contains(&"discoStopAdvertising".to_string()));
        assert_eq!(refusal(&ask(&e, "r3", "a", "x")).0, "unconfigured");
        let after_stop = e.status();
        assert_eq!(after_stop["serving"], false);
        assert_eq!(after_stop["mounted"], true);
        assert_eq!(after_stop["advertised"], false);
        assert_eq!(after_stop["advertisePending"], false);
        assert_eq!(after_stop["counts"]["refused"], 2);

        lp::fake::install(Box::new(|_, m, _| Err(format!("unscripted {m}"))));
        let resume = e.serve(&mut state, &args.to_string()).unwrap();
        assert_eq!(resume["mounted"], true);
        assert_eq!(resume["advertisePending"], true);
        assert!(
            lp::fake::calls().is_empty(),
            "must not re-call mountProtocol"
        );
        assert_eq!(e.status()["serving"], true);

        lp::fake::install(Box::new(|_, m, _| match m {
            "connectedPeers" => Ok(json!(["P0"])),
            "discoStartAdvertising" => Ok(json!(true)),
            "discoStopAdvertising" => Err("libp2p unavailable".into()),
            m => Err(format!("unscripted {m}")),
        }));
        lock(&e.inner.ads.advertiser)
            .tick(&e.inner.ads, Toy::CODEC)
            .unwrap();
        assert_eq!(e.status()["advertised"], true);
        let stop_err = e.stop().unwrap();
        assert_eq!(stop_err["stopped"], true);
        assert_eq!(stop_err["wasServing"], true);
        assert_eq!(stop_err["advertised"], true);
        assert!(stop_err["advertiseError"]
            .as_str()
            .unwrap()
            .contains("libp2p unavailable"));
        assert_eq!(e.status()["serving"], false);
        assert_eq!(refusal(&ask(&e, "r4", "a", "x")).0, "unconfigured");

        lp::fake::clear();
    }

    #[test]
    fn peer_voucher_end_to_end_enforces_max_uses_rollback_settled_and_rejections() {
        use auth_vectors::authoriser::voucher::{issue_voucher, issuer_pubkey_hex};

        let store = tmp("peer-voucher-e2e");
        let issuer_sk = [0x77; 32];
        let other_sk = [0x88; 32];
        let issuer_pk = issuer_pubkey_hex(&issuer_sk).unwrap();
        let vid_ok = [0x10; 16];
        let vid_revoked = [0x20; 16];
        let vid_expired = [0x30; 16];

        let voucher_ok = issue_voucher(&issuer_sk, "alloc-aud", vid_ok, 0, 2).unwrap();
        let voucher_revoked = issue_voucher(&issuer_sk, "alloc-aud", vid_revoked, 0, 2).unwrap();
        let voucher_expired = issue_voucher(&issuer_sk, "alloc-aud", vid_expired, 1, 2).unwrap();
        let voucher_wrong_aud = issue_voucher(&issuer_sk, "other-aud", vid_ok, 0, 2).unwrap();
        let voucher_wrong_issuer = issue_voucher(&other_sk, "alloc-aud", vid_ok, 0, 2).unwrap();
        let mut voucher_tampered = voucher_ok.clone();
        voucher_tampered[92] ^= 0x01;

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let entered_tx = Mutex::new(entered_tx);
        let release_rx = Mutex::new(release_rx);
        lp::fake::install_sync(move |_, m, a| match m {
            "mountProtocol" => Err("refused in test".into()),
            "submit" if a[0] == "acct:alice/slow" => {
                let _ = entered_tx.lock().unwrap().send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
                Ok(json!({ "landed": a[0] }))
            }
            "submit" if a[0] == "acct:bob/full" => Ok(json!({ "error": "full" })),
            "submit" => Ok(json!({ "landed": a[0] })),
            m => Err(format!("unscripted {m}")),
        });

        let e = peer_engine();
        let args = json!({
            "scope": SCOPE,
            "advertise": false,
            "consumedNullifiersPath": store,
            "authVerifiers": {
                "peer-voucher": {
                    "config": {
                        "issuers": [issuer_pk],
                        "audience": "alloc-aud",
                        "revoked": [hex::encode(vid_revoked)],
                    }
                }
            },
        });
        assert_eq!(
            serve(&e, &args).unwrap_err(),
            "mountProtocol: refused in test"
        );

        let send_voucher_req =
            |id: &str, peer: &str, what: &str, payload: &[u8], is_async: bool| {
                let mut req = request(id, "peer-voucher", what);
                req.authentication_payload = payload.to_vec();
                req.async_submit = is_async;
                let frame = e.handle_request(&req.encode(), Some(peer));
                SponsorResponse::decode(&frame).unwrap()
            };
        let send_voucher = |id: &str, peer: &str, what: &str, payload: &[u8]| {
            send_voucher_req(id, peer, what, payload, false)
        };

        // Concurrent async_submit claims on a 2-use voucher reserve slots 0 and 1 in JobStore
        // immediately, so a 3rd concurrent claimant is refused with credential_used even before
        // claimant 1 finishes executing.
        let sub1 = send_voucher_req("r1", PEER, "acct:alice/slow", &voucher_ok, true);
        assert_eq!(sub1.status, Status::Accepted);
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let sub2 = send_voucher_req("r2", OTHER_PEER, "acct:bob/full", &voucher_ok, true);
        assert_eq!(sub2.status, Status::Accepted);
        assert_eq!(e.status()["inFlight"], 2);

        let sub3 = send_voucher_req("r3", PEER, "acct:carol/early", &voucher_ok, true);
        assert_eq!(refusal(&sub3).0, "credential_used");

        let _ = release_tx.send(());
        e.wait_idle();

        let j1 = sub1.job_id.as_deref().unwrap();
        let j2 = sub2.job_id.as_deref().unwrap();
        assert_eq!(
            grant(&send(&e, &status_query("p1", j1, "acct:alice/slow")))["landed"],
            "acct:alice/slow"
        );
        // Claimant 2's NotSubmitted rolled back slot 1 so claimant 2 can now succeed.
        assert_eq!(
            send(&e, &status_query("p2", j2, "acct:bob/full")).status,
            Status::NotSubmitted
        );

        // Retry by claimant 1 hits settled() without burning a slot.
        assert_eq!(
            grant(&send_voucher("r4", PEER, "done-before", &voucher_ok)),
            json!("settled")
        );
        assert_eq!(
            grant(&send_voucher("r5", OTHER_PEER, "acct:bob/1", &voucher_ok))["landed"],
            "acct:bob/1"
        );
        // 3rd distinct claimant is refused with credential_used.
        assert_eq!(
            refusal(&send_voucher("r6", PEER, "acct:carol/1", &voucher_ok)).0,
            "credential_used"
        );

        // Expired, revoked, wrong audience, wrong issuer, and tampered bytes are all rejected.
        assert_eq!(
            refusal(&send_voucher("r7", PEER, "x", &voucher_expired)),
            ("auth_rejected", "voucher has expired")
        );
        assert_eq!(
            refusal(&send_voucher("r8", PEER, "x", &voucher_revoked)),
            ("auth_rejected", "voucher has been revoked")
        );
        assert_eq!(
            refusal(&send_voucher("r9", PEER, "x", &voucher_wrong_aud)),
            ("auth_rejected", "voucher signature invalid")
        );
        assert_eq!(
            refusal(&send_voucher("r10", PEER, "x", &voucher_wrong_issuer)),
            ("auth_rejected", "voucher signature invalid")
        );
        assert_eq!(
            refusal(&send_voucher("r11", PEER, "x", &voucher_tampered)),
            ("auth_rejected", "voucher signature invalid")
        );

        lp::fake::clear();
        cleanup_store(&store);
    }
}
