use std::sync::{Mutex, MutexGuard};

mod advert;
mod engine;
mod live;
pub mod nullifiers;
mod read_only;

pub use advert::served_pairs;
pub use engine::{
    Configured, Denial, Engine, ExecError, Refusal, Service, Spend, DEFAULT_CONFIRM_BUDGET_S,
};
pub use live::ServeState;
pub use read_only::{ReadOnly, Responder};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
