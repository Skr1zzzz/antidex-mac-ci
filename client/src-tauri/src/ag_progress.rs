//! Progress for one Antigravity launch. The worker preparing a macOS bundle can
//! take the reporter with it when it needs an extra copy/signing step.
use crate::ag_patch::PatchSummary;
use serde::Serialize;
use tauri::{AppHandle, Emitter};

#[derive(Clone, Serialize)]
struct Progress {
    step: u8,
    total: u8,
    percent: u8,
    label: String,
    detail: String,
    done: bool,
    ok: bool,
}

type Reporter = Box<dyn Fn(&Progress) + Send + Sync>;

pub struct Launch {
    report: Option<Reporter>,
    progress: Progress,
    checking_since: Option<std::time::Instant>,
}

impl Launch {
    pub fn begin(handle: &AppHandle, enabled: bool, restart: bool) -> Self {
        let report = enabled.then(|| {
            let handle = handle.clone();
            Box::new(move |p: &Progress| {
                let _ = handle.emit("antigravity-launch-progress", p);
            }) as Reporter
        });
        Self::new(report, restart)
    }

    fn new(report: Option<Reporter>, restart: bool) -> Self {
        let mut launch = Self {
            report,
            checking_since: None,
            progress: Progress {
                step: 0, total: 4 + u8::from(restart), percent: 0,
                label: String::new(), detail: String::new(), done: false, ok: true,
            },
        };
        launch.advance(15, "Проверяю прокси профиля…", "Проверяю соединение и страну выхода.");
        launch
    }

    fn emit(&self) {
        if let Some(report) = &self.report {
            report(&self.progress);
        }
    }

    fn advance(&mut self, percent: u8, label: &str, detail: &str) {
        if self.report.is_none() { return; }
        self.progress.step += 1;
        self.progress.percent = percent;
        self.progress.label = label.into();
        self.progress.detail = detail.into();
        self.emit();
    }

    pub fn closing(&mut self) {
        self.advance(30, "Закрываю открытый Antigravity…", "Жду завершения предыдущего сеанса.");
    }

    pub fn checking(&mut self) {
        self.checking_since = Some(std::time::Instant::now());
        // The program may already have closed while the restart prompt was open.
        self.progress.total = self.progress.step + 3;
        self.advance(55, "Проверяю и применяю обход…", "Проверяю файлы Antigravity.");
    }

    #[cfg(any(target_os = "macos", test))]
    pub fn copying(&mut self) {
        self.progress.total += 1;
        self.advance(70, "Создаю и подписываю копию…", "macOS не разрешила изменить исходное приложение.");
    }

    fn record_files(&mut self, summary: Option<&PatchSummary>) {
        if let Some(started) = self.checking_since.take().filter(|_| self.report.is_some()) {
            let code = match summary {
                Some(s) if s.ok > 0 && s.failed == 0 => None,
                Some(s) => Some(crate::diagnostics::file_code(s.last_error.as_deref().unwrap_or_default(), s.bundle_permission_denied)),
                None => Some("file_check_failed"),
            };
            crate::record(crate::Stage::Files, started, code, crate::Transport::Local);
        }
    }

    pub fn starting(&mut self, summary: Option<&PatchSummary>) {
        self.record_files(summary);
        let detail = if cfg!(target_os = "macos") {
            "Открываю в изолированной среде профиля."
        } else {
            "Открываю программу с настройками профиля."
        };
        self.advance(85, "Запускаю Antigravity через прокси…", detail);
    }

    pub fn finish(&mut self, summary: Option<PatchSummary>) -> Option<String> {
        self.progress.done = true;
        self.progress.ok = summary.as_ref().is_some_and(|s| s.ok > 0 && s.failed == 0);
        let note = if self.report.is_some() && !self.progress.ok {
            let code = summary.as_ref().map(|s| crate::diagnostics::file_code(
                s.last_error.as_deref().unwrap_or_default(), s.bundle_permission_denied));
            Some(match code {
                Some("file_locked") => "Файл занят. Закрой Antigravity и повтори запуск.",
                Some("access_denied") => "Не хватает прав на изменение файлов Antigravity. Проверь права доступа.",
                _ => "Не удалось подтвердить изменения во всех файлах Antigravity.",
            }.to_string())
        } else { summary.map(|s| s.note()) };
        if self.progress.ok {
            self.advance(100, "Готово — обход применён", "Antigravity запущен через прокси профиля.");
        } else {
            self.advance(100, "Antigravity запущен с предупреждением", note.as_deref().unwrap_or("Не удалось подтвердить состояние обхода."));
        }
        note
    }

    #[cfg(target_os = "macos")]
    pub fn awaiting_restart(&mut self) {
        self.stop("Antigravity уже открыт", "Подтверди перезапуск, чтобы продолжить.");
    }

    fn stop(&mut self, label: &str, detail: &str) {
        self.progress.done = true;
        self.progress.ok = false;
        self.progress.label = label.into();
        self.progress.detail = detail.into();
        self.emit();
    }
}

impl Drop for Launch {
    fn drop(&mut self) {
        self.record_files(None);
        // A failed check, early return or cancelled worker must stop the shimmer.
        // The command itself returns the error, never broadcast network details.
        if self.report.is_some() && !self.progress.done {
            self.stop("Не удалось запустить Antigravity", "Запуск остановлен на этом шаге.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_steps_taken_and_keeps_warnings() {
        for restart in [false, true] {
            for copy in [false, true] {
                let mut launch = Launch::new(Some(Box::new(|_| {})), restart);
                assert_eq!(launch.progress.percent, 15);
                if restart { launch.closing(); }
                launch.checking();
                assert_eq!(launch.progress.step, 2 + u8::from(restart));
                if copy { launch.copying(); }
                let summary = PatchSummary {
                    ok: 1, failed: usize::from(copy), bundle_permission_denied: false,
                    last_error: copy.then(|| "файл занят".to_owned()),
                    ..PatchSummary::empty()
                };
                launch.starting(Some(&summary));
                let note = launch.finish(Some(summary));
                let p = &launch.progress;
                assert_eq!(p.step, 4 + u8::from(restart) + u8::from(copy));
                assert_eq!((p.total, p.percent, p.done, p.ok), (p.step, 100, true, !copy));
                if copy { assert_eq!(p.detail, note.unwrap()); }
            }
        }
    }

    #[test]
    fn early_return_terminates_progress_at_the_failed_step() {
        let (send, events) = std::sync::mpsc::channel();
        {
            let mut launch = Launch::new(Some(Box::new(move |p| send.send(p.clone()).unwrap())), false);
            launch.checking();
        }
        let steps: Vec<_> = events.iter().map(|p| (p.percent, p.done, p.ok)).collect();
        assert_eq!(steps, [(15, false, true), (55, false, true), (55, true, false)]);
    }
}
