use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write as _;
use std::path::Path;

use serde_json::{json, Value};

const JOURNAL_SUFFIX: &str = ".jobs";
const JOURNAL_TMP_SUFFIX: &str = ".jobs.tmp";
const JOURNAL_VERSION: u64 = 1;
const MAX_COMPLETED_HISTORY: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobStage {
    Queued,
    Submitting,
    Submitted,
}

impl JobStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Submitting => "submitting",
            Self::Submitted => "submitted",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "queued" => Some(Self::Queued),
            "submitting" => Some(Self::Submitting),
            "submitted" => Some(Self::Submitted),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminalJob {
    Granted(Vec<u8>),
    NotSubmitted(String),
    Unconfirmed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobOutcomeHook {
    pub module: String,
    pub auth_type: String,
    pub scope: String,
    pub action_hex: String,
    pub nullifier: Option<String>,
    pub identity: Option<String>,
    pub scheme: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveJob {
    pub job_id: String,
    pub scope: Option<String>,
    pub action_kind: String,
    pub action: Vec<u8>,
    pub reserved_nullifiers: Vec<String>,
    pub stage: JobStage,
    pub tx_hash: Option<String>,
    pub outcome_hook: Option<JobOutcomeHook>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupJob {
    Active {
        stage: JobStage,
        tx_hash: Option<String>,
    },
    Terminal(TerminalJob),
    Unknown,
}

#[derive(Default)]
pub struct JobStore {
    journal_path: Option<String>,
    active: HashMap<String, ActiveJob>,
    completed_order: VecDeque<String>,
    completed: HashMap<String, TerminalJob>,
    unconfirmed_hooks: HashMap<String, JobOutcomeHook>,
}

fn journal_path_for(nullifiers_path: &str) -> Option<String> {
    let trimmed = nullifiers_path.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(format!("{trimmed}{JOURNAL_SUFFIX}"))
    }
}

impl JobStore {
    /// Opens the job journal paired with `nullifiers_path` (`""` disables persistence) and
    /// returns any active jobs recovered from disk that are not already tracked in memory.
    pub fn open(&mut self, nullifiers_path: &str) -> Result<Vec<ActiveJob>, String> {
        let next_path = journal_path_for(nullifiers_path);
        let recovered = match &next_path {
            Some(p) => load_journal(p)?,
            None => Vec::new(),
        };
        self.journal_path = next_path;
        let mut newly_loaded = Vec::new();
        for job in recovered {
            if !self.active.contains_key(&job.job_id) && !self.completed.contains_key(&job.job_id) {
                newly_loaded.push(job);
            }
        }
        Ok(newly_loaded)
    }

    pub fn lookup(&self, job_id: &str) -> LookupJob {
        if let Some(active) = self.active.get(job_id) {
            return LookupJob::Active {
                stage: active.stage,
                tx_hash: active.tx_hash.clone(),
            };
        }
        if let Some(done) = self.completed.get(job_id) {
            return LookupJob::Terminal(done.clone());
        }
        LookupJob::Unknown
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn active_reserved_nullifiers(&self, job_id: &str) -> Vec<String> {
        self.active
            .get(job_id)
            .map(|j| j.reserved_nullifiers.clone())
            .unwrap_or_default()
    }

    /// True when an active `Queued` job currently reserves `nul` (before it has been committed
    /// to `NullifierStore` on `Submitting`).
    pub fn is_reserved(&self, nul: &str) -> bool {
        self.active
            .values()
            .any(|j| j.reserved_nullifiers.iter().any(|k| k == nul))
    }

    /// Finds any `<prefix><tie>` key reserved by an active job.
    pub fn suffix_of(&self, prefix: &str) -> Option<&str> {
        self.active.values().find_map(|j| {
            j.reserved_nullifiers
                .iter()
                .find_map(|k| k.strip_prefix(prefix))
        })
    }

    pub fn insert_queued(&mut self, mut job: ActiveJob) -> Result<(), String> {
        job.stage = JobStage::Queued;
        let job_id = job.job_id.clone();
        self.completed.remove(&job_id);
        self.unconfirmed_hooks.remove(&job_id);
        self.active.insert(job_id.clone(), job);
        if let Err(e) = self.flush() {
            self.active.remove(&job_id);
            return Err(e);
        }
        Ok(())
    }

    pub fn mark_submitting(&mut self, job_id: &str) -> Result<Option<Vec<String>>, String> {
        let Some(job) = self.active.get_mut(job_id) else {
            return Ok(None);
        };
        let prev = job.stage;
        job.stage = JobStage::Submitting;
        let keys = job.reserved_nullifiers.clone();
        if let Err(e) = self.flush() {
            if let Some(j) = self.active.get_mut(job_id) {
                j.stage = prev;
            }
            return Err(e);
        }
        Ok(Some(keys))
    }

    pub fn mark_submitted(&mut self, job_id: &str, tx_hash: &str) {
        if let Some(job) = self.active.get_mut(job_id) {
            job.stage = JobStage::Submitted;
            if !tx_hash.is_empty() {
                job.tx_hash = Some(tx_hash.to_owned());
            }
            let _ = self.flush();
        }
    }

    pub fn finish(&mut self, job_id: &str, outcome: TerminalJob) -> Option<ActiveJob> {
        let removed = self.active.remove(job_id);
        self.record_terminal(job_id.to_owned(), outcome);
        let _ = self.flush();
        removed
    }

    pub fn record_terminal(&mut self, job_id: String, outcome: TerminalJob) {
        if !self.completed.contains_key(&job_id) {
            if self.completed_order.len() >= MAX_COMPLETED_HISTORY {
                if let Some(oldest) = self.completed_order.pop_front() {
                    self.completed.remove(&oldest);
                    self.unconfirmed_hooks.remove(&oldest);
                }
            }
            self.completed_order.push_back(job_id.clone());
        }
        if !matches!(outcome, TerminalJob::Unconfirmed(_)) {
            self.unconfirmed_hooks.remove(&job_id);
        }
        self.completed.insert(job_id, outcome);
    }

    pub fn record_unconfirmed_hook(&mut self, job_id: String, hook: JobOutcomeHook) {
        if self.completed.contains_key(&job_id) {
            self.unconfirmed_hooks.insert(job_id, hook);
        }
    }

    pub fn take_unconfirmed_hook(&mut self, job_id: &str) -> Option<JobOutcomeHook> {
        self.unconfirmed_hooks.remove(job_id)
    }

    pub fn flush(&self) -> Result<(), String> {
        let Some(path) = &self.journal_path else {
            return Ok(());
        };
        write_journal(path, self.active.values())
    }
}

fn encode_job(job: &ActiveJob) -> Value {
    let mut v = json!({
        "job_id": job.job_id,
        "action_kind": job.action_kind,
        "action_hex": hex::encode(&job.action),
        "reserved_nullifiers": job.reserved_nullifiers,
        "stage": job.stage.as_str(),
    });
    if let Some(scope) = &job.scope {
        v["scope"] = json!(scope);
    }
    if let Some(tx) = &job.tx_hash {
        v["tx_hash"] = json!(tx);
    }
    if let Some(hook) = &job.outcome_hook {
        let mut hv = json!({
            "module": hook.module,
            "auth_type": hook.auth_type,
            "scope": hook.scope,
            "action_hex": hook.action_hex,
        });
        if let Some(nul) = &hook.nullifier {
            hv["nullifier"] = json!(nul);
        }
        if let Some(id) = &hook.identity {
            hv["identity"] = json!(id);
        }
        if let Some(scheme) = &hook.scheme {
            hv["scheme"] = json!(scheme);
        }
        v["outcome_hook"] = hv;
    }
    v
}

fn decode_outcome_hook(v: &Value) -> Result<JobOutcomeHook, String> {
    let str_field = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("job journal outcome_hook missing string '{k}'"))
    };
    Ok(JobOutcomeHook {
        module: str_field("module")?.to_owned(),
        auth_type: str_field("auth_type")?.to_owned(),
        scope: str_field("scope")?.to_owned(),
        action_hex: str_field("action_hex")?.to_owned(),
        nullifier: v
            .get("nullifier")
            .and_then(Value::as_str)
            .map(str::to_owned),
        identity: v.get("identity").and_then(Value::as_str).map(str::to_owned),
        scheme: v.get("scheme").and_then(Value::as_str).map(str::to_owned),
    })
}

fn decode_job(v: &Value) -> Result<ActiveJob, String> {
    let str_field = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("job journal missing string '{k}'"))
    };
    let job_id = str_field("job_id")?.to_owned();
    let action_kind = str_field("action_kind")?.to_owned();
    let action = hex::decode(str_field("action_hex")?)
        .map_err(|e| format!("job journal bad action_hex: {e}"))?;
    let stage_raw = str_field("stage")?;
    let stage = JobStage::from_str(stage_raw)
        .ok_or_else(|| format!("job journal unknown stage '{stage_raw}'"))?;
    let reserved_nullifiers = match v.get("reserved_nullifiers") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "job journal reserved_nullifiers must be strings".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err("job journal reserved_nullifiers must be an array".into()),
    };
    let scope = v.get("scope").and_then(Value::as_str).map(str::to_owned);
    let tx_hash = v.get("tx_hash").and_then(Value::as_str).map(str::to_owned);
    let outcome_hook = match v.get("outcome_hook") {
        None | Some(Value::Null) => None,
        Some(hv) if hv.is_object() => Some(decode_outcome_hook(hv)?),
        Some(_) => return Err("job journal outcome_hook must be an object".into()),
    };
    Ok(ActiveJob {
        job_id,
        scope,
        action_kind,
        action,
        reserved_nullifiers,
        stage,
        tx_hash,
        outcome_hook,
    })
}

fn load_journal(path: &str) -> Result<Vec<ActiveJob>, String> {
    let contents = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read {path}: {e}")),
    };
    if contents.trim().is_empty() {
        return Ok(Vec::new());
    }
    let root: Value = serde_json::from_str(&contents).map_err(|e| format!("parse {path}: {e}"))?;
    let version = root
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{path}: missing version"))?;
    if version != JOURNAL_VERSION {
        return Err(format!(
            "{path}: unsupported journal version {version} (expected {JOURNAL_VERSION})"
        ));
    }
    let jobs = root
        .get("jobs")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{path}: missing jobs array"))?;
    jobs.iter().map(decode_job).collect()
}

fn write_journal<'a>(path: &str, jobs: impl Iterator<Item = &'a ActiveJob>) -> Result<(), String> {
    let mut entries: Vec<&ActiveJob> = jobs.collect();
    entries.sort_by(|a, b| a.job_id.cmp(&b.job_id));
    if entries.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("remove {path}: {e}")),
        }
    }
    let encoded = json!({
        "version": JOURNAL_VERSION,
        "jobs": entries.into_iter().map(encode_job).collect::<Vec<_>>(),
    })
    .to_string();

    let tmp_path = format!("{path}{JOURNAL_TMP_SUFFIX}");
    if let Some(parent) = Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        if !parent.exists() {
            return Err(format!("open {path}: parent directory does not exist"));
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp_path)
        .map_err(|e| format!("open {tmp_path}: {e}"))?;
    file.write_all(encoded.as_bytes())
        .map_err(|e| format!("write {tmp_path}: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("sync {tmp_path}: {e}"))?;
    fs::rename(&tmp_path, path).map_err(|e| format!("rename {tmp_path} -> {path}: {e}"))
}
