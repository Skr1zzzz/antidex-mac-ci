use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::sync::watch;

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    #[default]
    Disconnected,
    Protected,
    Leak,
}

#[derive(Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    #[default]
    Disconnected,
    Protected,
    Leak,
    Reconnecting,
}

#[derive(Default)]
struct State {
    verdict: Verdict,
    retries: usize,
    revision: u64,
}

impl State {
    fn invalidate(&mut self) {
        self.verdict = Verdict::Disconnected;
        self.revision = self.revision.wrapping_add(1);
    }

    fn status(&self) -> Status {
        if self.retries > 0 {
            return Status::Reconnecting;
        }
        match self.verdict {
            Verdict::Disconnected => Status::Disconnected,
            Verdict::Protected => Status::Protected,
            Verdict::Leak => Status::Leak,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Protection(watch::Sender<State>);

impl Default for Protection {
    fn default() -> Self {
        Self(watch::channel(State::default()).0)
    }
}

impl Protection {
    pub fn status(&self) -> Status {
        self.0.borrow().status()
    }

    pub fn revision(&self) -> u64 {
        self.0.borrow().revision
    }

    pub fn invalidate(&self) {
        self.0.send_modify(State::invalidate);
    }

    pub fn set_verdict(&self, verdict: Verdict, revision: Option<u64>) {
        self.0.send_modify(|s| {
            match verdict {
                Verdict::Disconnected if revision.is_none() || revision == Some(s.revision) => s.invalidate(),
                _ if revision == Some(s.revision) => s.verdict = verdict,
                _ => {}
            }
        });
    }

    pub fn retrying(&self) -> RetryGuard {
        let rev = self.0.borrow().revision;
        self.0.send_modify(|s| s.retries += 1);
        RetryGuard { state: self.0.clone(), revision: rev, succeeded: false }
    }

    pub fn publish(&self, app: AppHandle) {
        let mut changes = self.0.subscribe();
        tauri::async_runtime::spawn(async move {
            let mut last = Status::default();
            loop {
                let status = changes.borrow_and_update().status();
                if last != status {
                    last = status;
                    let _ = app.emit("protection:status", status);
                    #[cfg(windows)]
                    crate::desktop::tray_status(&app, status);
                }
                if changes.changed().await.is_err() {
                    break;
                }
            }
        });
    }
}

/// Cancellation and concurrent retries must both leave the indicator in the correct state.
/// Defaults to failed until `succeeded()` is called explicitly before returning.
pub(crate) struct RetryGuard {
    state: watch::Sender<State>,
    revision: u64,
    succeeded: bool,
}

impl RetryGuard {
    pub fn succeeded(&mut self) {
        self.succeeded = true;
    }

    pub fn failed(&mut self) {
        self.succeeded = false;
    }
}

impl Drop for RetryGuard {
    fn drop(&mut self) {
        self.state.send_modify(|s| {
            if !self.succeeded && s.revision == self.revision {
                s.invalidate();
            }
            s.retries -= 1;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_reconnect_expires_previous_exit_evidence() {
        let protection = Protection::default();
        let previous = protection.revision();
        protection.set_verdict(Verdict::Protected, Some(previous));
        assert!(protection.status() == Status::Protected);
        let mut retry = protection.retrying();
        assert!(protection.status() == Status::Reconnecting);
        retry.failed();
        drop(retry);
        protection.set_verdict(Verdict::Protected, Some(previous));
        assert!(protection.status() == Status::Disconnected);
        protection.set_verdict(Verdict::Protected, Some(protection.revision()));
        assert!(protection.status() == Status::Protected);

        // Cancelled retry (dropped without calling succeeded()) must invalidate the stale Protected verdict.
        let cancelled = protection.retrying();
        assert!(protection.status() == Status::Reconnecting);
        drop(cancelled);
        assert!(protection.status() == Status::Disconnected);

        // Confirmed recovery keeps Protected intact.
        protection.set_verdict(Verdict::Protected, Some(protection.revision()));
        let mut ok = protection.retrying();
        ok.succeeded();
        drop(ok);
        assert!(protection.status() == Status::Protected);
    }

    #[test]
    fn disconnected_invalidates_a_late_protected_event() {
        let protection = Protection::default();
        for with_revision in [true, false] {
            let revision = protection.revision();
            protection.set_verdict(Verdict::Protected, Some(revision));
            protection.set_verdict(Verdict::Disconnected, Some(revision.wrapping_sub(1)));
            assert!(protection.status() == Status::Protected);
            assert_eq!(protection.revision(), revision);
            protection.set_verdict(Verdict::Disconnected, with_revision.then_some(revision));
            assert!(protection.status() == Status::Disconnected);
            assert_ne!(protection.revision(), revision);
            protection.set_verdict(Verdict::Protected, Some(revision));
            assert!(protection.status() == Status::Disconnected);
        }
    }
}
