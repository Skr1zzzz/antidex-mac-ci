// The webview gets display fields only. Credentials and file paths are resolved in Rust.
// All launch surfaces use the same commands. A displayed effort is never an implicit override.
window.cockpitGateway = {
  busy: false,
  epoch: 0,
  profileEpoch: 0,
  setEffort(value) {
    // Programs launches through the same gateway without a selector of its own.
    this.pendingEffort = value;
    for (const id of ['shopCodexEffort', 'cockpitCodexEffort']) {
      const select = $(id);
      if (select) select.value = value;
    }
  },
  sandboxHint(s) {
    return s.codex_sandbox_elevated
      ? 'При запуске Codex или применении настроек шлюза Antidex сменит песочницу с elevated на mxc, чтобы убрать повторные запросы UAC в Windows.'
      : '';
  },
  modelInfo(s, showHint = true) {
    return [s.model, s.effort && 'глубина ' + s.effort, showHint && this.sandboxHint(s)].filter(Boolean).join(' · ');
  },
  profile() {
    return current && !gateNeeded() ? current.id : null;
  },
  async status(id = this.profile(), quick = false) {
    const s = await invoke('cockpit_status', { id, quick });
    if (this.profile() !== id) throw new Error('Профиль изменился. Повтори проверку.');
    return s;
  },
  async focus() {
    try { return await invoke('cockpit_focus') === true; }
    catch { return false; }
  },
  // Hold the same lock through the write and its authoritative status read.
  // Both panels invalidate their pending polls before the first IPC call.
  async run(operation, fn) {
    if (this.busy || (this.preparing && (operation === 'codex' || operation === 'google'))) {
      return { status: 'busy', message: 'Шлюз занят. Дождись завершения текущего действия.' };
    }
    this.busy = true;
    const request = ++this.epoch;
    document.dispatchEvent(new Event('cockpit:gateway-start'));
    let success = false, cliStarted = false;
    try {
      const result = await fn(() => { cliStarted = true; });
      success = !result?.status || result.status === 'started';
      return result;
    } finally {
      let snapshot;
      if (cliStarted || (success && (operation === 'apply' || operation === 'quotas'))) {
        try { snapshot = await this.status() || null; }
        catch { snapshot = null; } // Keep Apply disabled until a poll succeeds.
      }
      if (request === this.epoch) {
        this.busy = false;
        const detail = { operation, success, snapshot };
        document.dispatchEvent(new CustomEvent('cockpit:gateway-end', { detail }));
      }
    }
  },
  async ensureCockpit(id, purpose, report, active = () => true) {
    if (this.preparing) throw new Error('Cockpit Tools уже запускается. Дождись запуска и повтори попытку.');
    const programs = window.connectPrograms;
    if (!programs) throw new Error('Не удалось проверить установку Cockpit Tools.');
    const profileEpoch = this.profileEpoch;
    let deadline = Date.now() + 15_000;
    const timeout = () => new Error('Время ожидания Cockpit Tools истекло. Проверь программу и повтори запуск.');
    const check = () => {
      if (!active() || this.profile() !== id || this.profileEpoch !== profileEpoch) {
        throw new Error('Профиль изменился. Повтори запуск.');
      }
      if (Date.now() >= deadline) throw timeout();
    };
    // Time out the await itself. A late scan/status reply must never resume the launch.
    const wait = async (work, failure = 'Не удалось подготовить Cockpit Tools.') => {
      const run = async () => {
        check();
        try { return await work(); }
        catch { check(); throw new Error(failure); }
      };
      let timer;
      try {
        const result = await Promise.race([
          run(),
          new Promise((_, reject) => { timer = setTimeout(() => reject(timeout()), deadline - Date.now()); }),
        ]);
        check();
        return result;
      } finally { clearTimeout(timer); }
    };
    const probe = async () => {
      const failure = 'Не удалось проверить Cockpit Tools.';
      const s = await wait(() => this.status(id, true), failure);
      if (!s || s.install_error) throw new Error(s?.install_error || failure);
      return s;
    };
    const matches = s => s?.running && s.profile_matches === true;
    this.preparing = true;
    try {
      await wait(() => programs.reload(), 'Не удалось проверить установку Cockpit Tools.');
      if (!programs.tool('cockpit')?.path) throw new Error('Установи Cockpit Tools для Windows и повтори запуск.');
      let s = await probe();
      if (!matches(s)) {
        // A request may have appeared during the program scan. Starting another
        // instance can trigger a restart prompt and invalidate the transaction.
        const readError = 'Не удалось проверить запрос OAuth в Cockpit Tools. Повтори попытку.';
        const pending = await wait(() => invoke('cockpit_pending_oauth'), readError);
        if (pending?.available) {
          if (purpose === 'oauth') return { pending };
          throw new Error('В Cockpit Tools открыт запрос OAuth. Заверши его перед сменой профиля.');
        }
        if (pending?.available !== false) throw new Error(readError);
        report('Запускаем Cockpit Tools через Antidex…', 'busy');
        // The start IPC can wait for UAC and cannot be cancelled by a JS timer.
        // Keep ownership until it settles, then give readiness its own deadline.
        check();
        const failure = 'Не удалось запустить Cockpit Tools. Проверь подключение и установку программы.';
        let started;
        try { started = await programs.start('cockpit'); }
        catch { throw new Error(failure); }
        deadline = Date.now() + 15_000;
        check();
        const status = started?.status ?? started;
        if (status === 'cancelled') return { cancelled: true };
        if (status !== 'started') throw new Error(failure);
        report('Ждём готовность Cockpit Tools…', 'busy');
        s = await probe();
      }
      let focused;
      for (let attempt = 0; attempt < 6; attempt++) {
        if (attempt) {
          await wait(() => new Promise(resolve => setTimeout(resolve, 750)));
          s = await probe();
        }
        if (!matches(s)) continue;
        if (focused === undefined) {
          focused = await wait(() => this.focus());
        }
        if (purpose === 'oauth' || s.native_ready || (purpose !== 'codex' && !s.native_enabled)) {
          return { status: s, focused };
        }
        if (attempt === 0) report('Ждём готовность Native API Cockpit Tools…', 'busy');
      }
      if (!matches(s)) throw timeout();
      if (!s.native_enabled) throw new Error('Включи Native API в Cockpit Tools и повтори запуск.');
      throw new Error('Время ожидания Native API истекло. Проверь настройки Cockpit Tools и повтори запуск.');
    } finally { this.preparing = false; }
  },
  async launch(platform, id, effort, report = () => {}) {
    const codex = platform === 'codex';
    const name = codex ? 'Codex CLI (GPT)' : 'Antigravity CLI (Google)';
    const profileEpoch = this.profileEpoch;
    const sameProfile = () => !!id && this.profile() === id && this.profileEpoch === profileEpoch;
    const cancelled = { status: 'cancelled', message: 'Запуск отменён.' };
    if (!sameProfile()) return cancelled;
    try {
      const outcome = await this.run(platform, async markStarted => {
        if (isWindows) {
          const result = await this.ensureCockpit(id, platform, report);
          if (result.cancelled || !sameProfile()) return cancelled;
          // Direct launches from AI Tools need the same guard as the Programs list.
          const programs = window.connectPrograms;
          if (!await programs.protect(codex ? 'codex' : 'agy', id) || !sameProfile()) return cancelled;
        }
        report('Запускаем ' + name + ' через Cockpit…', 'busy');
        markStarted();
        const result = codex
          ? await invoke('cockpit_launch_codex_cli', { id, effort: effort.value || this.pendingEffort || null })
          : await invoke('cockpit_launch_google_cli', { id });
        if (!sameProfile()) return cancelled;
        if (codex) this.setEffort('');
        return { status: 'started', message: result || name + ' запущен.' };
      });
      if (!sameProfile()) return cancelled;
      report(outcome.message, outcome.status === 'started' ? 'ok' : 'error');
      return outcome;
    } catch (e) {
      if (!sameProfile()) return cancelled;
      const message = String(e?.message || e || 'Не удалось запустить ' + name + '.');
      report(message, 'error');
      return { status: 'failed', message };
    }
  },
  async launchFromPanel(platform, id, effort, report) {
    const outcome = await this.launch(platform, id, effort, (text, state) => {
      if (state === 'busy') report(text, state);
    });
    if (this.profile() !== id) return;
    const { status, message } = outcome || {};
    if (status === 'started') report(message || 'CLI запущен.', 'ok');
    else if (status === 'cancelled') report(message || 'Запуск отменён.', '');
    else if (status === 'busy') report(message || 'Шлюз занят. Повтори запуск позже.', '');
    else report(message || 'Не удалось запустить CLI.', 'error');
  },
};

(() => {
  const panel = $('cockpitCard');
  if (!isWindows || !panel) return;
  const gateway = window.cockpitGateway;
  panel.hidden = false;
  const advanced = panel;
  const cliStatus = $('cockpitCliStatus');
  const codexEffort = $('cockpitCodexEffort');
  for (const select of [codexEffort, $('shopCodexEffort')]) {
    select.addEventListener('change', () => gateway.setEffort(select.value));
  }
  const modeButtons = [...$('cockpitMode').querySelectorAll('button')];
  const groups = new Map();
  const profile = () => gateway.profile();
  const visible = () => advanced.open && !$('view-shop').hidden && !document.hidden;
  let mode = null, listening = false, loaded = false, modeDirty = false, reading = false, timer;
  // Compare each control to its own last confirmed value, including before the first poll.
  // A quota edit must never turn the displayed mode or port into an implicit override.
  function draftField(id, property) {
    const el = $(id);
    let saved = el[property];
    return {
      update(value) {
        if (el[property] === saved) el[property] = value;
        saved = value;
      },
      changed() { return el[property] !== saved; },
      accept() { saved = el[property]; },
      restore() { el[property] = saved; },
    };
  }
  const portField = draftField('cockpitPort', 'value');
  const codexField = draftField('cockpitAutoCodex', 'checked');
  const googleField = draftField('cockpitAutoAgy', 'checked');
  const alwaysOn = $('cockpitAlwaysOn');
  const bindingNote = $('cockpitAlwaysOnNote');
  let effortProfile = profile();
  function syncControls() {
    const locked = gateway.busy;
    if (locked) panel.setAttribute('aria-busy', 'true');
    else panel.removeAttribute('aria-busy');
    panel.querySelectorAll('button, input, select').forEach(el => { el.disabled = locked; });
    for (const id of ['cockpitApply', 'cockpitAlwaysOn', 'cockpitAutoCodex', 'cockpitAutoAgy']) {
      $(id).disabled = locked || !loaded;
    }
  }
  syncControls();
  const node = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };
  function say(target, text = '', kind = '') {
    target.textContent = text;
    target.className = 'msg' + (kind ? ' ' + kind : '');
  }
  const problem = e => String(e?.message || e || 'Не удалось получить данные.');
  const when = seconds => {
    if (!seconds) return '';
    const d = new Date(seconds * 1000);
    return Number.isFinite(d.getTime()) ? d.toLocaleString('ru-RU', {
      day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit',
    }) : '';
  };
  function setMode(value) {
    mode = value;
    for (const b of modeButtons) {
      b.classList.toggle('on', b.dataset.mode === mode);
      b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
    }
    $('cockpitPortRow').hidden = mode !== 'gateway';
    $('cockpitHint').textContent = !mode
      ? 'Режим Codex не подтверждён. «Применить» сохранит только настройки квот. Для смены режима выбери его явно.'
      : mode === 'other'
      ? 'Выбран другой провайдер. «Применить» сохранит только настройки квот. Запуск Codex через Cockpit сменит провайдера и сохранит копию config.toml.'
      : (mode === 'gateway'
        ? 'Antidex добавит провайдер в config.toml Codex и сохранит копию. После применения открой новую сессию Codex.'
        : 'Codex будет использовать обычный вход OpenAI. При смене провайдера Antidex сохранит копию config.toml.');
  }
  let bindingRevision = 0;
  async function showBinding(s, autostart) {
    const request = ++bindingRevision;
    alwaysOn.checked = !!s.always_on;
    if (!alwaysOn.checked) {
      bindingNote.textContent = 'При включении Antidex будет запускаться вместе с Windows и готовить подключение в трее.';
      return;
    }
    const bound = current?.id === s.binding_profile ? current
      : typeof profiles !== 'undefined' && profiles.find(p => p.id === s.binding_profile);
    const renderNote = autostartState => {
      const note = autostartState === true && s.binding_note?.includes('автозапуск')
        ? s.binding_note.replace(/\s*Не удалось включить автозапуск Windows\.?(?:\s*Запускай Antidex вручную\.?)?/g, '').trim() || null
        : s.binding_note;
      bindingNote.textContent = [
        s.binding_ready ? 'Маршрут готов' : 'Маршрут не готов',
        s.binding_profile && 'профиль ' + (bound?.name || s.binding_profile),
        s.binding_relay_port && 'порт ' + s.binding_relay_port,
      ].filter(Boolean).join(' · ') + '. ' + [
        note, 'Оставь Antidex в трее.',
        s.binding_strict_ok ? 'Защита активна.'
          : window.connectPrograms.isStrictOptedOut('cockpit') ? 'Строгая защита отключена.'
          : 'Защита включится при запуске Cockpit через Antidex.',
        autostartState === false && !note?.includes('автозапуск')
          ? 'Автозапуск Windows выключен. Включи его в «Настройках».' : null,
      ].filter(Boolean).join(' ');
    };
    renderNote(autostart);
    if (typeof autostart !== 'boolean') {
      try { autostart = await invoke('autostart_status'); }
      catch { return; }
      if (request === bindingRevision) renderNote(autostart);
    }
  }
  window.addEventListener('app:autostart-changed', async event => {
    // Our own toggle already returned the new binding from cockpit_always_on.
    if (event.detail?.source === 'cockpit') return;
    const request = ++bindingRevision;
    try {
      const s = await gateway.status();
      if (request === bindingRevision) showBinding(s, event.detail?.autostart);
    } catch { /* The next status poll will retry. */ }
  });
  let providerSwitch = false;
  function status(s) {
    showBinding(s);
    listening = s.listening;
    $('cockpitTitle').textContent = ['Cockpit Tools', s.version, s.running ? '· запущен' : '· не запущен'].filter(Boolean).join(' ');
    const native = $('cockpitNative');
    const linked = s.running && s.profile_matches && !!profile();
    const ready = !!(linked && s.native_ready);
    native.textContent = [s.native_port ? 'Native API · ' + s.native_port : '',
      ready ? 'Через Antidex' : s.running && !linked ? 'Открыт вне выбранного профиля' : s.native_error].filter(Boolean).join(' · ');
    native.classList.toggle('ready', ready);
    $('cockpitStart').hidden = !(s.running && !linked && profile());
    $('cockpitCodexModel').textContent = gateway.modelInfo(s, false) || 'Модель по умолчанию в Codex';
    const hint = $('cockpitSandboxHint');
    hint.textContent = gateway.sandboxHint(s);
    hint.hidden = !hint.textContent;
    // The IPC also reports a configuration mismatch. That one requires an explicit choice even when a port error is shown.
    const retryGateway = s.mode === 'gateway' && !s.listening && !s.mismatch
      && !s.error?.startsWith('Настройки Codex и Antidex различаются.');
    const pollWarning = !s.mismatch && s.error?.startsWith('Автопереключение.');
    const providerNote = !s.error && !s.mismatch && s.provider_note;
    providerSwitch = !!providerNote && s.mode === 'account' && s.mode_known !== false;
    const known = !s.mismatch && s.mode_known !== false && (!s.error || pollWarning || retryGateway)
      && ['account', 'gateway', 'other'].includes(s.mode)
      && (!s.listening || s.mode === 'gateway' || providerSwitch);
    $('cockpitRoute').textContent = providerNote || (!known ? (s.listening ? 'Шлюз слушает 127.0.0.1:' + s.port : 'Режим Codex не подтверждён')
      : s.mode === 'other' ? 'Другой провайдер в config.toml'
      : s.mode === 'account' ? 'Вход в Codex через OpenAI'
        : s.listening ? 'Шлюз слушает 127.0.0.1:' + s.port : 'Шлюз остановлен. Нажми «Применить».');
    if (!modeDirty) setMode(known ? s.mode : null);
    portField.update(String(s.port));
    loaded = typeof s.auto_codex === 'boolean' && typeof s.auto_agy === 'boolean';
    if (loaded) {
      codexField.update(s.auto_codex);
      googleField.update(s.auto_agy);
    }
    say($('cockpitError'), s.error || '', s.error ? 'err' : '');
    syncControls();
  }
  function quotaLine(title, quota) {
    const line = node('div', 'cockpit-window');
    const text = node('span', '', title + ' · ' + (quota ? quota.remaining + '%' : 'нет данных'));
    line.append(text);
    if (quota) {
      const meter = node('progress');
      meter.max = 100;
      meter.value = quota.remaining;
      meter.setAttribute('aria-label', 'Остаток квоты · ' + title);
      const reset = when(quota.reset);
      line.append(meter, node('span', 's-sub', reset ? 'Сброс ' + reset : ''));
      if (!quota.remaining) text.className = 'depleted';
    }
    return line;
  }
  function accountRow(platform, a) {
    const row = node('div', 's-row cockpit-account');
    const copy = node('div', 's-copy');
    const email = node('div', 'cockpit-email', a.email || a.id);
    const info = [a.plan, ...(a.tags || []), platform === 'codex' && !a.member ? 'Вне пула Native API' : ''].filter(Boolean);
    copy.append(email);
    if (info.length) copy.append(node('div', 's-sub', info.join(' · ')));
    const id = node('details', 'cockpit-id');
    id.append(node('summary', '', 'ID'), node('span', 'mono', a.id));
    copy.append(id);
    const q = a.quota;
    const windows = node('div', 'cockpit-windows');
    if (platform === 'codex') windows.append(quotaLine('5 ч', q?.hourly), quotaLine('Неделя', q?.weekly));
    else windows.append(quotaLine('Gemini', q?.gemini));
    if (q?.auth_error || q?.stale || q?.updated) {
      const meta = node('div', q?.auth_error ? 's-sub depleted' : 's-sub', [
        q.auth_error ? 'Проблема авторизации — требуется повторный вход' : q.stale ? 'Устаревшие данные' : '',
        q.updated ? 'Обновлено ' + when(q.updated) : '',
      ].filter(Boolean).join(' · '));
      windows.append(meta);
    }
    copy.append(windows);
    row.append(copy);
    if (a.active) row.append(node('span', 'cockpit-active', 'Активен'));
    else {
      const choose = node('button', 'btn ghost', 'Сделать активным');
      choose.type = 'button';
      choose.setAttribute('aria-label', 'Сделать активным ' + (a.email || a.id));
      choose.onclick = () => action(async () => {
        say($('cockpitMsg'), 'Переключаем аккаунт…');
        await invoke('cockpit_switch', { platform, id: requireProfile(), accountId: a.id });
        say($('cockpitMsg'));
        await loadGroup(platform, false, gateway.epoch);
        loaded = false;
        status(await gateway.status());
      });
      row.append(choose);
    }
    return row;
  }
  function group(platform, title, help) {
    const box = node('details', 'cockpit-group');
    const head = node('summary', 's-row');
    const copy = node('div', 's-copy');
    const active = node('div', 's-sub', 'Загружаем аккаунты…');
    copy.append(node('div', 's-title', title), active);
    head.append(copy, node('span', 'cockpit-chevron', '⌄'));
    const controls = node('div', 's-row');
    const refresh = node('button', 'btn ghost', 'Обновить квоты');
    refresh.type = 'button';
    refresh.onclick = () => action(async () => {
      requireProfile();
      await loadGroup(platform, true, gateway.epoch);
    });
    controls.append(node('div', 's-copy s-sub', help), refresh);
    const list = node('div'), note = node('div', 'msg'), result = node('div', 'msg');
    result.setAttribute('role', 'status');
    box.append(head, controls, note, result, list);
    $('cockpitGroups').append(box);
    groups.set(platform, { box, active, list, note, result, refresh, request: 0 });
  }
  group('codex', 'Codex · ChatGPT', 'Активный аккаунт привязан к Codex. Для запросов Native API Cockpit сам выбирает аккаунт из пула. Проценты показывают остаток квоты.');
  group('antigravity', 'Gemini · Antigravity', 'Показан наибольший остаток среди текстовых моделей Gemini. При смене аккаунта сохраняется копия входа agy. Если agy уже открыт, может понадобиться перезапуск.');
  async function loadGroup(platform, refresh, request, expectedProfile = profile()) {
    const g = groups.get(platform);
    const read = ++g.request;
    const stale = () => read !== g.request || request !== gateway.epoch || profile() !== expectedProfile;
    if (refresh) say(g.result, 'Обновляем квоты через Antidex…');
    try {
      const data = await invoke('cockpit_accounts', { platform, refresh, id: expectedProfile });
      if (stale() || !data) return;
      const rows = data.accounts;
      const active = rows.find(a => a.active);
      g.active.textContent = [active ? (active.email || active.id) : 'Активный аккаунт не выбран', 'Всего ' + rows.length].join(' · ');
      say(g.note, data.notice);
      say(g.result, data.error || (rows.length ? '' : 'Добавь аккаунт в Cockpit Tools.'), data.error ? 'err' : '');
      // Do not repeatedly move keyboard focus or close an expanded ID during background checks.
      const key = JSON.stringify(rows);
      if (g.key !== key) {
        g.key = key;
        g.list.replaceChildren(...rows.map(a => accountRow(platform, a)));
      }
    } catch (e) {
      if (stale()) return;
      say(g.result, problem(e), 'err');
      if (!g.key) g.active.textContent = 'Список недоступен';
    }
  }
  document.addEventListener('cockpit:pool-changed', function refreshPool() {
    if (!visible()) return;
    if (gateway.busy) document.addEventListener('cockpit:gateway-end', refreshPool, { once: true });
    else loadGroup('codex', false, gateway.epoch);
  });
  function requireProfile() {
    const id = profile();
    if (!id) throw new Error('Сначала настрой подключение в разделе «Прокси».');
    return id;
  }
  async function load() {
    if (!visible() || gateway.busy || reading) return;
    reading = true;
    const request = ++gateway.epoch;
    const startProfile = profile();
    try {
      const s = await gateway.status(startProfile);
      if (request !== gateway.epoch || profile() !== startProfile) return;
      if (!s) throw new Error('Не удалось обновить настройки шлюза.');
      status(s);
      await Promise.all([...groups.keys()].map(p => loadGroup(p, false, request, startProfile)));
    } catch (e) {
      if (request !== gateway.epoch || profile() !== startProfile) return;
      loaded = false;
      syncControls();
      say($('cockpitError'), problem(e), 'err');
    }
    finally { if (request === gateway.epoch) reading = false; }
  }
  async function action(fn, operation = 'settings') {
    try { await gateway.run(operation, fn); }
    catch (e) { say($('cockpitMsg'), problem(e), 'err'); }
  }
  for (const button of modeButtons) button.onclick = async () => {
    if (gateway.busy) return;
    const quickSwitch = providerSwitch && loaded && button.dataset.mode === 'gateway' && !portField.changed();
    modeDirty = true;
    setMode(button.dataset.mode);
    if (quickSwitch) {
      await $('cockpitApply').onclick();
      if (modeDirty && providerSwitch) { modeDirty = false; setMode('account'); }
    }
  };
  alwaysOn.addEventListener('change', () => {
    if (!loaded || gateway.busy) return;
    const enabled = alwaysOn.checked;
    ++bindingRevision;
    return action(async () => {
      const id = profile();
      let s;
      try {
        if (enabled) requireProfile();
        bindingNote.textContent = enabled ? 'Проверяем подключение…' : 'Отключаем постоянный режим…';
        s = await invoke('cockpit_always_on', { enabled, id });
      } catch (error) {
        alwaysOn.checked = !enabled;
        bindingNote.textContent = problem(error);
        throw error;
      }
      showBinding(s);
      window.dispatchEvent(new CustomEvent('app:autostart-changed', { detail: { source: 'cockpit' } }));
      if (id !== profile()) status(await gateway.status());
    }, 'always-on');
  });
  $('cockpitFree').onclick = () => action(async () => {
    const port = $('cockpitPort').valueAsNumber;
    $('cockpitPort').value = await invoke('cockpit_free_port', { from: Number.isInteger(port) && port > 0 && port <= 65535 ? port : 58269 });
    say($('cockpitMsg'), 'Порт свободен. Нажми «Применить», чтобы открыть его.');
  });
  $('cockpitStart').onclick = () => action(async () => {
    const id = requireProfile();
    const report = text => say($('cockpitMsg'), text);
    const result = await gateway.ensureCockpit(id, 'manual', report);
    if (result.cancelled) return report('Запуск отменён.');
    status(result.status);
    report(result.focused ? '' : 'Cockpit Tools запущен. Нажми «Открыть Cockpit», чтобы показать окно.');
  });
  document.addEventListener('cockpit:gateway-start', () => {
    reading = false;
    say(cliStatus);
    say($('cockpitMsg'));
    syncControls();
  });
  document.addEventListener('cockpit:gateway-end', ({ detail: { operation, success, snapshot } }) => {
    // CLI launches do not submit this form. Let the snapshot update only untouched controls.
    if (success && operation === 'apply') {
      modeDirty = false;
      portField.accept();
    }
    if (operation === 'apply' || operation === 'quotas') {
      for (const field of [codexField, googleField]) {
        if (success) field.accept();
        else field.restore();
      }
    }
    if (snapshot) {
      status(snapshot);
      if (operation === 'apply' || operation === 'quotas') {
        say($('cockpitMsg'), operation === 'quotas' ? 'Настройки квот сохранены.' : 'Настройки сохранены. Открой новую сессию Codex.', 'ok');
      }
      if (visible()) {
        for (const platform of groups.keys()) loadGroup(platform, false, gateway.epoch);
      }
    } else if (snapshot === null) {
      loaded = false;
      say($('cockpitError'), 'Не удалось обновить настройки шлюза. Дождись повторной проверки.', 'err');
    }
    syncControls();
  });
  function launchCli(platform) {
    if (gateway.busy) return;
    const id = profile();
    if (!id) return say(cliStatus, 'Сначала настрой подключение в разделе «Прокси».', 'err');
    return gateway.launchFromPanel(platform, id, codexEffort, (text, state) =>
      say(cliStatus, text, state === 'error' ? 'err' : state));
  }
  $('cockpitCodexLaunch').onclick = () => launchCli('codex');
  $('cockpitGoogleLaunch').onclick = () => launchCli('google');
  const saveQuotasNow = () => {
    if (!loaded || gateway.busy) return;
    return action(async () => {
      const autoCodex = $('cockpitAutoCodex').checked, autoAgy = $('cockpitAutoAgy').checked;
      const port = $('cockpitPort').valueAsNumber;
      await invoke('cockpit_apply', { mode: 'other', port: $('cockpitPort').validity.valid && port ? port : 58270,
        autoCodex, autoAgy, id: autoCodex || autoAgy ? requireProfile() : profile() });
    }, 'quotas');
  };
  $('cockpitAutoCodex').addEventListener('change', saveQuotasNow);
  $('cockpitAutoAgy').addEventListener('change', saveQuotasNow);
  $('cockpitApply').onclick = () => {
    if (!loaded || gateway.busy) return;
    // Rust treats "other" as a quota-only write, preserving the live listener, port and config.toml.
    const flagsChanged = codexField.changed() || googleField.changed();
    const needsListener = mode === 'gateway' && (!listening || portField.changed());
    const quotasOnly = !mode || mode === 'other' || (!modeDirty && !needsListener && flagsChanged);
    if (!quotasOnly && mode === 'gateway' && !$('cockpitPort').reportValidity()) return;
    return action(async () => {
      const autoCodex = $('cockpitAutoCodex').checked, autoAgy = $('cockpitAutoAgy').checked;
      const port = $('cockpitPort').valueAsNumber;
      await invoke('cockpit_apply', { mode: quotasOnly ? 'other' : mode, port: $('cockpitPort').validity.valid && port ? port : 58270,
        autoCodex, autoAgy, id: autoCodex || autoAgy ? requireProfile() : profile() });
    }, quotasOnly ? 'quotas' : 'apply');
  };
  function observe() {
    clearInterval(timer);
    if (visible()) { load(); timer = setInterval(load, 30000); }
  }
  function readNewProfile() {
    if (!loaded) load();
  }
  advanced.addEventListener('toggle', observe);
  document.addEventListener('app:tab-changed', observe);
  document.addEventListener('visibilitychange', observe);
  function contextChanged() {
    const next = profile();
    if (next !== effortProfile) {
      ++gateway.profileEpoch;
      ++bindingRevision;
      loaded = false;
      syncControls();
      say(cliStatus);
      $('cockpitNative').textContent = 'Проверяем локальный API…';
      $('cockpitNative').classList.toggle('ready', false);
      $('cockpitStart').hidden = true;
      $('cockpitRoute').textContent = '';
      providerSwitch = false;
      gateway.setEffort('');
      // Invalidate any in-flight poll from the previous profile so stale quotas/errors cannot paint here (#440).
      if (!gateway.busy) {
        ++gateway.epoch;
        reading = false;
      } else document.addEventListener('cockpit:gateway-end', readNewProfile, { once: true });
      for (const g of groups.values()) {
        g.key = null;
        g.active.textContent = 'Загружаем аккаунты…';
        say(g.note);
        say(g.result);
        g.list.replaceChildren();
      }
    }
    effortProfile = next;
    observe();
  }
  document.addEventListener('app:account-changed', contextChanged);
  document.addEventListener('app:profile-changed', contextChanged);
})();
