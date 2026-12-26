// «Подключить»: the programs people link their Claude in (editors and apps, started on their own through the proxy),
// the console agents, the ones not installed yet (a link to their site) and every other installed program.
(() => {
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  // Both program lists are rebuilt on a rescan. Keep one inspection and one event
  // listener outside the rows, and repaint a replacement row from the latest state.
  const antigravity = (() => {
    let result = null, checking = false, revision = 0;
    let progress = null, clearTimer = 0, target = 'desktop', launching = null;

    function panel(cli = false) {
      const el = document.createElement('div');
      el.className = 'ag-panel';
      el.dataset.ag = cli ? 'cli' : 'desktop';
      if (!cli) {
        el.innerHTML = `<button type="button" class="mh-chip ag-check">${uiIcon('search-check')}Проверить обход</button>
          <div class="ag-status" role="status" aria-live="polite"></div>`;
        el.querySelector('.ag-check').onclick = () => check();
      }
      el.insertAdjacentHTML('beforeend', `<div class="ag-progress" hidden>
        <div class="ag-head" role="status" aria-atomic="true"><b></b><span></span></div>
        <div class="ag-track" role="progressbar" aria-label="Запуск Antigravity" aria-valuemin="0" aria-valuemax="100"><i></i></div>
        <div class="ag-detail"></div></div>`);
      paint(el);
      return el;
    }

    function paint(el) {
      const checkButton = el.querySelector('.ag-check');
      if (checkButton) {
        checkButton.disabled = checking || !!launching || !!(progress && !progress.done);
        const status = el.querySelector('.ag-status');
        status.hidden = !checking && !result;
        if (checking) status.textContent = 'Проверяю файлы…';
        else if (result) {
          status.dataset.state = result.state;
          status.innerHTML = `<span class="ag-badge">${esc(result.title)}</span>
            <div class="ag-summary">${esc(result.detail)}</div>` +
            (result.items || []).map(item => `<div class="ag-file" data-ok="${esc(item.state ?? String(!!item.ok))}">
              ${uiIcon(item.state === 'none' ? 'minus' : item.ok ? 'check' : 'triangle-alert')}<span class="ag-target"><span class="ag-name" title="${esc(item.name)}">${esc(item.name)}</span>${item.place ? `<span class="ag-place" title="${esc(item.place)}">${esc(item.place)}</span>` : ''}</span><span class="ag-detail">${esc(item.detail)}</span></div>`).join('') +
            // The machine-wide route the app will use outside Antidex: a dead one is the failure
            // that reads as "обход перестал работать", so it is named next to the files.
            (result.env ? `<div class="ag-file ag-env" data-ok="${esc(result.env.state === 'alive' ? 'ok' : result.env.state === 'dead' ? 'missing' : 'none')}">
              ${uiIcon(result.env.state === 'alive' ? 'check' : result.env.state === 'dead' ? 'triangle-alert' : 'minus')}<span class="ag-target"><span class="ag-name">AG_LS_PROXY</span><span class="ag-place">маршрут</span></span><span class="ag-detail">${esc(result.env.detail)}</span></div>` : '');
        } else status.replaceChildren();
      }
      const box = el.querySelector('.ag-progress');
      const p = el.dataset.ag === target ? progress : null;
      box.hidden = !p;
      el.hidden = !checkButton && !p;
      if (!p) return;
      box.dataset.state = !p.done ? 'active' : p.ok ? 'ok' : 'warn';
      box.querySelector('b').textContent = p.label;
      box.querySelector('.ag-head span').textContent = `Шаг ${p.step} из ${p.total} · ${p.percent}%`;
      box.querySelector('.ag-detail').textContent = p.detail;
      const track = box.querySelector('.ag-track');
      track.setAttribute('aria-valuenow', p.percent);
      track.firstElementChild.style.width = `${p.percent}%`;
    }
    const repaint = () => document.querySelectorAll('.ag-panel').forEach(paint);

    function reveal(kind) {
      const card = document.querySelector(`#mhEnvs [data-ag="${kind}"]`)?.closest('.mh-item');
      if (!card || !card.getClientRects().length) return;
      const bounds = card.getBoundingClientRect();
      const view = $('view-connect').getBoundingClientRect();
      if (bounds.top < view.bottom && bounds.bottom > view.top) card.scrollIntoView({ block: 'nearest' });
    }

    function invalidate() {
      ++revision;
      checking = false;
      result = null;
    }

    async function check() {
      if (checking || launching || (progress && !progress.done)) return;
      const request = ++revision;
      checking = true;
      progress = result = null;
      clearTimeout(clearTimer);
      repaint();
      try {
        // Auto-detection includes the standalone CLI and the active macOS copy.
        const status = await invoke('antigravity_patch_status', { path: null });
        if (request === revision) result = status;
      } catch (error) {
        if (request === revision) result = { state: 'error', title: 'Проверка не удалась', detail: launchErrorMessage(error) };
      } finally {
        if (request === revision) { checking = false; repaint(); reveal('desktop'); }
      }
      return result;
    }

    function update(p) {
      clearTimeout(clearTimer);
      // Discard a read started before the launch changed the installation.
      invalidate();
      // Dock and desktop shortcuts start outside the webview, even after a CLI run.
      target = launching || 'desktop';
      progress = p;
      repaint();
      if (launching && (p.step === 1 || p.done)) reveal(target);
      if (p.done && p.ok) clearTimer = setTimeout(() => { progress = null; repaint(); }, 5000);
    }
    listen('antigravity-launch-progress', ({ payload }) => update(payload)).catch(() => {});

    async function launch(cli, command, args) {
      if (launching || (progress && !progress.done)) throw new Error('Antigravity уже запускается.');
      launching = cli ? 'cli' : 'desktop';
      repaint();
      try {
        return await invoke(command, args);
      } finally {
        // A cancelled restart or an interrupted IPC call may have no final event.
        launching = null;
        if (progress && !progress.done) progress = null;
        repaint();
      }
    }
    return { panel, check, launch, invalidate };
  })();
  const OTHERS_SHOWN = 24;
  // official download pages; opened in the profile's browser, so sites closed for the person's country open too
  const SITES = {
    claude: 'https://claude.ai/download',
    cursor: 'https://cursor.com/download',
    vscode: 'https://code.visualstudio.com/download',
    windsurf: 'https://windsurf.com/download',
    trae: 'https://www.trae.ai/download',
    kiro: 'https://kiro.dev/downloads/',
    antigravity: 'https://antigravity.google/download',
    zed: 'https://zed.dev/download',
    qoder: 'https://qoder.com/download',
    codebuddy: 'https://www.codebuddy.ai/ide',
    zcode: 'https://zcode.z.ai/en',
    opencode: 'https://opencode.ai/download',
  };
  let data = null;
  let loading = null;
  let strictReloadPending = null; // IDs explicitly disabled in the batch awaiting readback
  let loadError = '', restartError = '';
  const runs = new Map();   // tool id -> {traffic, error, busy, started, timer}
  const strictBusy = new Set(), strictErr = new Map(), strictRequired = new Set();
  const isMacClaude = tool => isMac && tool.id === 'claude-cli';
  const supportsStrict = tool => !isMacClaude(tool) && !!tool.path && tool.can_strict !== false;
  let filter = 'all';   // all | browser | console | ide | pc
  const BROWSER_EXE = /\\(chrome|msedge|firefox|brave|opera|launcher|browser|vivaldi|yandex|thorium|chromium|librewolf|waterfox|zen|floorp)\.exe$/i;
  const isBrowser = app => BROWSER_EXE.test(app.path || '') && /chrome|edge|firefox|brave|opera|vivaldi|yandex|браузер|browser|thorium|chromium|librewolf|waterfox|zen|floorp/i.test(app.name || '');
  let extensionCheck = null;
  const ONBOARDING_DONE = 'connectOnboardingDone';
  const steps = [$('connectSignIn'), $('connectPlan'), $('connectFirstApp')];
  let preparingProfile = false, profileError = '';

  function showOnboarding() {
    return !isAdmin() && localStorage.getItem(ONBOARDING_DONE) !== '1';
  }

  function renderSteps() {
    $('connectSteps').hidden = !accountReady || !showOnboarding();
    if ($('connectSteps').hidden) return;
    $('connectSteps').querySelector('.cn-step-cancel').hidden = !loginWaiting();
    const done = [acct.logged_in, acct.me?.active && !!subscriptionCountry(acct.me), false];
    const next = done.findIndex(value => !value);
    steps.forEach((button, i) => {
      const step = button.parentElement;
      step.toggleAttribute('data-done', !!done[i]);
      if (i === next) step.setAttribute('aria-current', 'step');
      else step.removeAttribute('aria-current');
      button.disabled = i !== next || (i === 1 && !acct.me) || (i === 2 && !current);
      button.title = button.disabled && !done[i] ? 'Сначала предыдущий шаг' : '';
      const mark = button.querySelector('.cn-step-mark');
      const label = button.lastChild;
      if (!button.dataset.label) button.dataset.label = label.textContent;
      label.textContent = i === 0 && loginWaiting() ? loginNote : button.dataset.label;
      if (done[i]) {
        mark.innerHTML = uiIcon('check');
        button.setAttribute('aria-label', `${button.textContent}, готово`);
      } else {
        mark.textContent = i + 1;
        button.removeAttribute('aria-label');
      }
    });
  }

  async function prepareFirstProfile() {
    if (!showOnboarding() || current || gateNeeded() || preparingProfile) return;
    preparingProfile = true;
    profileError = '';
    renderExit();
    try {
      const profile = await invoke('add_profile', { name: 'Подписка', proxy: null, ifEmpty: true });
      await loadProfiles(profile.id);
    } catch (e) {
      profileError = String(e?.message || e);
    } finally {
      preparingProfile = false;
      render();
    }
  }

  function say(text, kind) {
    const message = $('connectMsg');
    textWithTitle(message, text);
    message.classList.toggle('err', kind === 'err');
  }

  // ---------- the proxy line at the top: which exit the programs will use
  function renderExit() {
    renderSteps();
    const p = current, gate = gateNeeded();
    const check = profileChecks.get(p?.id);
    const needsCheck = !!p && !gate && !hasWorkingProfile();
    const waiting = gate === 'country' && proxyWaitingText(acct.me);
    const guidedGate = !waiting && showOnboarding() && (!accountReady || ['login', 'pay', 'country'].includes(gate));
    const profileFailed = !p && !gate && showOnboarding() && !!profileError;
    $('connectGate').hidden = guidedGate || preparingProfile || (!gate && !!p && !needsCheck);
    const flagBox = $('connectFlag');
    const code = gate ? '' : p?.mode === 'own' ? isoCountry(p.country) : subscriptionCountry(acct.me);
    if (flagBox.dataset.flag !== code) {
      if (code) setFlag(flagBox, code);
      else { flagBox.dataset.flag = ''; flagBox.innerHTML = uiIcon('network'); }
    }
    const country = code && (countryName(code) || code);
    const label = gate ? 'Прокси не подключён' : profileFailed ? 'Не удалось создать профиль' : !p ? 'Нет профиля' : country ? `Прокси · ${country}` : 'Прокси профиля';
    const note = gate === 'login' ? 'Войди через Telegram'
      : gate === 'pay' ? 'Нужна активная подписка'
      : gate === 'error' ? 'Нет связи с сервером'
      : gate ? waiting || 'Выбери страну прокси'
      : needsCheck ? (check?.pending ? 'Проверяю выход прокси…' : check?.error || 'Проверь выход прокси')
      : p ? p.name : profileFailed ? profileError : 'Сначала создай профиль';
    textWithTitle($('connectExit'), label);
    textWithTitle($('connectExitSub'), note);
    const action = $('connectGateBtn');
    action.hidden = !gate && !!p && !needsCheck;
    action.disabled = needsCheck && !!check?.pending;
    action.textContent = waiting ? 'Обновить' : needsCheck ? 'Проверить' : profileFailed ? 'Повторить' : 'Настроить';
    action.setAttribute('aria-label', waiting ? 'Обновить статус прокси' : needsCheck ? 'Проверить выход прокси'
      : profileFailed ? 'Повторить создание профиля' : 'Настроить прокси');
    const error = (data && loadError) || restartError;
    say(loading ? 'Ищу программы…' : error, !loading && error ? 'err' : '');
  }

  // ---------- one program and the state of its last start
  function status(tool) {
    const run = runs.get(tool.id);
    if (tool.command && run?.profile !== current?.id) return null;
    if (run?.error) return { cls: 'err', text: run.error };
    if (run?.busy) return { cls: 'wait', text: 'Запускаю через прокси…' };
    if (run?.stopping) return { cls: 'wait', text: 'Останавливаю…' };
    if (run?.trafficUnavailable) return { cls: 'warn', text: 'Не удалось проверить все соединения. Повторю проверку.' };
    if (run?.opened) return { cls: 'ok', text: 'Открыт с прокси и отпечатком профиля' };
    if (isMacClaude(tool) && run) return { cls: 'ok', text: 'Ссылку из Терминала открой в браузере Antidex.' };
    if (tool.command && run) return { cls: 'ok', text: 'Запущено через прокси' };
    const t = run?.traffic;
    if (t) {
      const strict = tool.strict === 'on';
      const hint = !strict && supportsStrict(tool) ? '. Включи строгий режим.' : '';
      if (t.foreign_proxy) return { cls: 'err', text: 'Программа подключилась к стороннему локальному прокси.' };
      if (t.direct_count) return { cls: 'err', text: `Мимо прокси: ${t.direct_count} ${plural(t.direct_count)} — ${t.direct.join(', ')}` + hint };
      // a connection past the proxy still opening: with strict mode on, the firewall stopped it
      if (t.attempts && !strict) return { cls: 'err', text: `Пытается выйти мимо прокси: ${t.attempts} ${plural(t.attempts)}` + hint };
    }
    if (run && current && run.profile !== current.id && t?.alive !== false) return { cls: 'warn', text: 'Открыто через прокси другого профиля — перезапусти' };
    if (t) {
      if (t.via_proxy) return { cls: 'ok', text: `Всё через прокси · ${t.via_proxy} ${plural(t.via_proxy)}` + (t.attempts ? ` · строгий режим не пустил ${t.attempts} мимо` : '') };
      if (t.alive || Date.now() - run.started < 8000) return { cls: 'wait', text: 'Запущено через прокси, жду первых соединений…' };
      if (run.started) return { cls: '', text: 'Закрыто' };
    }
    if (run && !t) return { cls: 'wait', text: 'Запущено через прокси, проверяю соединения…' };
    if (tool.running) return { cls: 'warn', text: 'Уже открыто без прокси' };
    return null;
  }
  function plural(n) {
    return n % 10 === 1 && n % 100 !== 11 ? 'соединение' : [2, 3, 4].includes(n % 10) && ![12, 13, 14].includes(n % 100) ? 'соединения' : 'соединений';
  }

  function icon(tool) {
    if (tool.icon) return `<img class="row-icon cn-icon" src="${esc(tool.icon)}" alt="">`;
    const name = tool.id === 'terminal' || tool.command ? 'square-terminal' : tool.id === 'browser' ? 'globe'
      : tool.xcode ? 'code-xml' : tool.id === 'claude' ? 'sparkles' : tool.ide ? 'code-xml' : 'layout-grid';
    return `<span class="row-icon">${uiIcon(name)}</span>`;
  }

  // a shortcut for a program card (not the browser, not a CLI command): it starts the program through Antidex
  const shortcutable = tool => isWindows && !!tool.path && !tool.command && !tool.xcode && tool.id !== 'browser';

  function normAppToken(raw) {
    let s = String(raw || '').trim().toLowerCase().replace(/\.(exe|app)$/i, '');
    return s.replace(/[^a-z0-9_.]+/g, '-').replace(/^[-._]+|[-._]+$/g, '');
  }

  function appProxyFor(tool) {
    const list = acct?.me?.app_proxies;
    if (!Array.isArray(list) || !list.length || !tool) return null;
    const cands = [];
    const add = v => { const t = normAppToken(v); if (t && !cands.includes(t)) cands.push(t); };
    add(tool.id?.startsWith('app:') ? tool.id.slice(4) : tool.id);
    if (tool.command) add(tool.command);
    if (tool.path) {
      const base = String(tool.path).split(/[\\/]/).pop() || '';
      add(base);
    }
    add(tool.name);
    if (tool.name) add(String(tool.name).split(/\s+/)[0]);
    return list.find(g => cands.includes(normAppToken(g.app_key))) || null;
  }

  function programRow(tool) {
    const id = esc(tool.id);
    const name = esc(tool.name);
    const ap = appProxyFor(tool);
    const apNote = ap ? ` · Прокси: ${countryName(ap.country) || ap.country}` : '';
    const tooltip = (tool.id.startsWith('app:') ? `${name}\n${esc(tool.path)}` : name) + esc(apNote);
    return `<div class="s-row cn-row" data-tool="${id}" data-kind="${tool.command || tool.id === 'terminal' ? 'cli' : 'app'}">
      ${icon(tool)}
      <div class="s-copy cn-copy">
        <div class="s-title truncate" title="${tooltip}"><span class="cn-name">${name}</span><span class="cn-shortcut-badge" data-shortcut-badge hidden>Через Antidex</span></div>
        <div class="s-sub cn-status truncate" role="status"></div>
      </div>
      <div class="cn-actions">
        ${tool.extension || tool.xcode ? `<button type="button" class="btn ghost icon-btn" data-app-connect="${id}" title="Подключить Claude" aria-label="Подключить Claude · ${name}">${uiIcon('plug')}</button>` : ''}
        ${supportsStrict(tool) ? `<label class="cn-strict" title="${strictTitle(tool)}">
          <span class="pl-switch"><input type="checkbox" role="switch" data-strict="${id}" aria-label="Строгий режим для ${name}"><span></span></span><span class="cn-strict-label">Строгий режим</span>
        </label>` : ''}
        ${shortcutable(tool) ? `<button type="button" class="btn ghost icon-btn" data-shortcut="${id}" title="Управление ярлыками Windows" aria-label="Ярлыки Windows · ${name}">${uiIcon('external-link')}</button>` : ''}
        ${tool.xcode ? '' : `<button type="button" class="btn ghost icon-btn cn-stop" data-stop="${id}" hidden title="Остановить" aria-label="Остановить · ${name}">${uiIcon('square')}</button>
        <button type="button" class="btn ghost${isMacClaude(tool) ? '' : ' icon-btn'}" data-launch="${id}">${uiIcon('play')}${isMacClaude(tool) ? '<span>Строгий запуск</span>' : ''}</button>`}
      </div>
    </div>`;
  }
  // What strict mode really covers: the program's own files. DNS lookups are made by Windows itself.
  function strictTitle(tool) {
    if (tool.id === 'terminal') {
      const covers = tool.covers?.length ? tool.covers.join(', ') : 'PowerShell Antidex';
      return esc(`Строгий режим (киллсвитч) для терминала: ${covers} выходят в сеть только через прокси, даже если запустить их не отсюда. ` +
        'Встроенные программы Windows (curl.exe и другие из C:\\Windows) так закрыть нельзя: это сломает систему.');
    }
    const what = tool.command ? `${tool.name} выходит в сеть только через прокси, в каком бы терминале его ни запустили`
      : `${tool.name} выходит в сеть только через прокси`;
    return esc(`Строгий режим (киллсвитч): ${what}. Без Antidex у программы не будет сети. Закрываются файлы самой программы; адреса сайтов Windows узнаёт сама.`);
  }


  function missingRow(tool) {
    const id = esc(tool.id), name = esc(tool.name);
    return `<div class="cn-miss" data-missing="${id}">
      <div class="s-copy"><div class="s-title truncate">${name}</div><div class="s-sub truncate">${esc(tool.hint)}</div></div>
      <button type="button" class="btn ghost cn-get" data-download="${id}" title="Открыть сайт ${name} в браузере профиля">${uiIcon('download')}<span>Скачать</span></button>
    </div>`;
  }

  function renderProgram(row, tool, ready, strictReady) {
    const run = runs.get(tool.id);
    const strictPending = strictBusy.has(tool.id);
    const busy = !!run?.busy || strictPending || !!tool.connecting;
    const again = !tool.command && ((tool.running && !run) || (run && !run.busy && run.profile !== current?.id));
    const button = row.querySelector('[data-launch]');
    const action = run?.busy ? 'Запускаю…' : isMacClaude(tool) ? 'Строгий запуск' : again ? 'Перезапустить через прокси' : 'Запустить через прокси';
    if (button) {
      button.title = ready ? action : 'Сначала подключи прокси (шаги выше)';
      button.setAttribute('aria-label', `${action} · ${tool.name}`);
      button.querySelector('use').setAttribute('href', again || run?.busy ? '#i-refresh-cw' : '#i-play');
      // Keep the focused control available to the keyboard while its request is pending.
      button.disabled = !ready;
      button.ariaDisabled = ready ? String(busy || !!run?.stopping) : null;
      if (ready) button.removeAttribute('aria-describedby');
      else button.setAttribute('aria-describedby', 'connectExitSub');
    }

    const stop = row.querySelector('[data-stop]');
    if (stop) {
      const alive = !!run && !run.busy && !run.error && !tool.command && (run.traffic ? run.traffic.alive !== false : !!run.started);
      stop.hidden = !alive || tool.id === 'browser';
      stop.ariaDisabled = run?.stopping ? 'true' : null;
    }

    const connect = row.querySelector('[data-app-connect]');
    if (connect) {
      const hide = !!tool.connected && !tool.connecting;
      const restoreFocus = hide && document.activeElement === connect;
      connect.hidden = hide;
      connect.disabled = !tool.xcode && !ready;
      if (connect.disabled) connect.title = 'Сначала подключи прокси (шаги выше)';
      connect.setAttribute('aria-disabled', String(busy));
      if (restoreFocus) button?.focus({ preventScroll: true });
    }

    const toggle = row.querySelector('[data-strict]');
    if (toggle) {
      toggle.checked = tool.strict === 'on';
      row.classList.toggle('is-strict', toggle.checked);
      toggle.disabled = !strictReady;
      toggle.setAttribute('aria-disabled', String(!strictReady || busy));
      if (strictReady) toggle.removeAttribute('aria-describedby');
      else toggle.setAttribute('aria-describedby', 'connectExitSub');
    }
    const shortcutBtn = row.querySelector('[data-shortcut]');
    const shortcutBadge = row.querySelector('[data-shortcut-badge]');
    const managed = !!tool.shortcut_managed;
    if (shortcutBadge) shortcutBadge.hidden = !managed;
    if (shortcutBtn) {
      shortcutBtn.classList.toggle('is-managed', managed);
      shortcutBtn.title = managed
        ? 'Ярлык уже открывает программу через Antidex · Нажми, чтобы вернуть обычный ярлык'
        : 'Привязать ярлык Windows к Antidex';
      shortcutBtn.setAttribute('aria-label', `${managed ? 'Ярлык через Antidex' : 'Ярлыки Windows'} · ${tool.name}`);
    }
    const errors = strictErr.get(tool.id);
    const states = [status(tool)];
    if (errors) states.push({ cls: 'err', text: errors });
    if (tool.connectError && tool.connectError.profile === current?.id) {
      states.push({ cls: 'err', text: tool.connectError.text });
    }
    if (tool.connecting) states.push({ cls: 'wait', text: 'Подключаю Claude…' });
    if (strictPending) states.push({ cls: 'wait', text: 'Жду разрешения Windows…' });
    else if (tool.strict === 'unknown' && toggle) {
      states.push({ cls: 'warn', text: 'Строгий режим не проверен' });
    } else if (tool.strict === 'stale' && toggle) {
      states.push({ cls: 'warn', text: 'Строгий режим не действует', title: 'Проверь брандмауэр Windows и включи строгий режим заново.' });
    }
    const shown = states.filter(Boolean);
    const state = shown.find(s => s.cls === 'err') || shown.find(s => s.cls === 'warn') || shown.at(-1);
    // an ordinary browser goes through the proxy too, but it shows the real computer: accounts belong in the Antidex browser
    const ap = appProxyFor(tool);
    const apLabel = ap ? `Отдельный прокси: ${countryName(ap.country) || ap.country}` : '';
    const scLabel = managed ? 'Ярлык открывает программу через Antidex' : '';
    const titleEl = row.querySelector('.s-title');
    if (titleEl) {
      const apNote = ap ? ` · Прокси: ${countryName(ap.country) || ap.country}` : '';
      const scNote = managed ? ' · Ярлык через Antidex' : '';
      titleEl.title = (tool.id.startsWith('app:') ? `${tool.name}\n${tool.path}` : tool.name) + apNote + scNote;
    }
    const fallback = [scLabel, apLabel].filter(Boolean).join(' · ') || tool.summary || (tool.id.startsWith('app:') ? (isBrowser(tool) ? 'Для аккаунтов лучше браузер Antidex' : '') : tool.hint) || '';
    const line = row.querySelector('.cn-status');
    const text = state?.text || fallback;
    if (line.textContent !== text) line.textContent = text;
    line.dataset.state = state?.cls || '';
    line.title = shown.length ? shown.map(s => s.title || s.text).join('\n') : fallback;
  }

  // Read just this card back. A failed scan must not discard the card or the original error.
  async function readStrict(tool) {
    const scan = await invoke(tool.command ? 'apps_catalogue' : 'connect_tools').catch(() => null);
    if (tool.id.startsWith('app:')) return scan?.strict_others?.[tool.path.toLowerCase()] || 'unknown';
    const cards = tool.command ? scan?.clis : scan?.tools;
    return cards?.find(item => item.id === tool.id && item.path === tool.path)?.strict || 'unknown';
  }

  // Only an explicit disable can waive protection. Persist across reloads so an unknown
  // firewall read after a cancelled UAC cannot bypass repair.
  const strictKey = id => 'connectStrictRequired:' + id;
  function readStrictStored(id) {
    try { return typeof localStorage !== 'undefined' && localStorage.getItem(strictKey(id)) === 'required'; }
    catch { return false; }
  }
  function writeStrictStored(id, required) {
    try {
      if (typeof localStorage === 'undefined') return;
      if (required) localStorage.setItem(strictKey(id), 'required');
      else localStorage.removeItem(strictKey(id));
    } catch { /* ignore storage restrictions */ }
  }
  function needsStrict(id) {
    return strictRequired.has(id) || readStrictStored(id);
  }
  function rememberStrict(id, status, disabling = false) {
    if (status === 'on' || status === 'stale') {
      strictRequired.add(id);
      writeStrictStored(id, true);
    } else if (disabling && status === 'off') {
      strictRequired.delete(id);
      writeStrictStored(id, false);
    }
  }

  function applyStrictStatus(tool, status, on) {
    rememberStrict(tool.id, status, !on);
    tool.strict = status;
    const now = data?.byId.get(tool.id);
    if (now && now.path === tool.path) now.strict = status;
  }

  async function setStrict(tool, on) {
    if (!hasWorkingProfile() || strictBusy.has(tool.id) || runs.get(tool.id)?.busy || tool.connecting) { render(); return false; }
    strictBusy.add(tool.id);
    strictErr.delete(tool.id);
    render();
    try {
      const status = await invoke('connect_strict', { tool: tool.id, path: tool.path, on }).catch(e => {
        strictErr.set(tool.id, String(e?.message || e));
        return readStrict(tool);
      });
      if (loading) await loading;
      applyStrictStatus(tool, status, on);
      return !strictErr.has(tool.id) && status === (on ? 'on' : 'off');
    } finally {
      strictBusy.delete(tool.id);
      render();
    }
  }

  function renderList() {
    if (!data) return;
    const query = $('connectSearch').value.trim().toLocaleLowerCase();
    const matches = tool => tool.name.toLocaleLowerCase().includes(query) || tool.command?.includes(query);
    const want = kind => filter === 'all' || filter === kind;
    const apps = want('ide') ? data.apps.filter(matches) : [];
    const consoles = want('console') ? data.consoles.filter(matches) : [];
    const browsers = want('browser') ? data.browsers.filter(matches) : [];
    const missing = want('console') ? data.missing.filter(tool => isMacClaude(tool) && matches(tool)) : [];
    const others = want('pc') ? data.others.filter(matches) : [];
    $('connectBrowser').innerHTML = browsers.map(programRow).join('');
    $('connectBrowserGroup').hidden = !browsers.length;
    $('connectFeatured').innerHTML = apps.map(programRow).join('');
    const ag = $('connectFeatured').querySelector('[data-tool="antigravity"] .cn-copy');
    if (ag) ag.append(antigravity.panel());
    $('connectAppsGroup').hidden = !apps.length;
    $('connectConsole').innerHTML = consoles.map(programRow).join('');
    const agy = $('connectConsole').querySelector('[data-tool="agy"] .cn-copy');
    if (agy) agy.append(antigravity.panel(true));
    $('connectConsoleGroup').hidden = !consoles.length;
    $('connectMissing').innerHTML = missing.map(missingRow).join('');
    $('connectMissingGroup').hidden = !missing.length;
    const list = $('connectOtherList');
    list.parentElement.hidden = !want('pc') || (!!query && !others.length && !!(apps.length || consoles.length || missing.length || browsers.length));
    $('connectNothing').hidden = !!(apps.length || consoles.length || browsers.length || missing.length || (want('pc') && (others.length || !query)));
    renderBulk();
    const shownOthers = filter === 'pc' ? 400 : OTHERS_SHOWN;
    list.innerHTML = others.slice(0, shownOthers).map(programRow).join('') ||
      `<div class="s-row muted">${query ? 'Ничего не найдено' : 'Других программ нет'}</div>`;
    const more = $('connectMore');
    more.hidden = others.length <= shownOthers;
    if (!more.hidden) more.textContent = filter === 'pc' ? `Ещё ${others.length - shownOthers} · уточни поиск` : `Ещё ${others.length - shownOthers} · открой «Программы ПК» или уточни поиск`;
  }

  function render() {
    renderExit();
    if (!data) return;
    renderBulk();
    const ready = !!current && !gateNeeded();
    const strictReady = hasWorkingProfile();
    for (const row of $('connectBody').querySelectorAll('[data-tool]')) {
      renderProgram(row, data.byId.get(row.dataset.tool), ready, strictReady);
    }
  }

  function mergePrograms(scan, catalogue, xcode) {
    const known = new Map((scan?.tools || []).filter(tool => tool.path).map(tool => [tool.id, tool]));
    for (const app of catalogue?.tools || []) {
      if (!app.path || isMac) continue;
      const tool = known.get(app.id) || app;
      tool.extension = app.extension;
      known.set(tool.id, tool);
    }
    // the catalogue's programs that are not on this computer: a link to their site instead of a start button
    const missing = new Map();
    if (!isMac) {
      for (const tool of [...(scan?.tools || []), ...(catalogue?.tools || [])]) {
        if (!tool.path && !known.has(tool.id) && SITES[tool.id]) missing.set(tool.id, { ...tool, site: SITES[tool.id] });
      }
    }
    const clis = [];
    for (const cli of catalogue?.clis || []) {
      if (isMac && !isMacClaude(cli)) continue;
      if (cli.installed) {
        clis.push(isMacClaude(cli) ? { ...cli, summary: 'В Терминале, только через прокси профиля' } : cli);
      } else if (isMacClaude(cli)) {
        missing.set(cli.id, { ...cli, site: 'https://code.claude.com/docs/en/setup', hint: 'Установи Claude Code и обнови список программ' });
      }
    }
    const commands = new Set(clis.map(tool => tool.command));
    const terminal = known.get('terminal');
    known.delete('terminal');
    const browser = (scan?.tools || []).find(tool => tool.id === 'browser');
    known.delete('browser');
    missing.delete('browser');
    if (terminal) terminal.summary = (scan.clis || []).filter(cmd => !commands.has(cmd)).join(' · ');
    const apps = [...known.values()];
    if (isMac) apps.push({ id: 'xcode', name: 'Xcode', xcode: true, summary: xcode?.bridge ? '' : 'mcpbridge не найден' });
    const consoles = [terminal, ...clis].filter(Boolean);
    const browsers = browser ? [browser] : [];
    const featured = [...apps, ...consoles, ...browsers];   // PC browsers join `browsers` below

    const usedPaths = new Set(featured.flatMap(tool => tool.path ? [tool.path.toLowerCase()] : []));
    const others = [];
    const shortcutOthers = new Set(scan?.shortcut_others || []);
    const viaAntidexOthers = scan?.via_antidex_others || {};
    for (const app of scan?.others || []) {
      const path = app.path.toLowerCase();
      if (usedPaths.has(path)) continue;
      usedPaths.add(path);
      const tool = {
        ...app,
        id: 'app:' + path,
        strict: scan.strict_others?.[path],
        shortcut_managed: shortcutOthers.has(path),
        via_antidex: viaAntidexOthers[path] || null,
      };
      if (isBrowser(app)) browsers.push(tool);
      else if (app.ide) apps.push(tool);
      else others.push(tool);
    }
    const byId = new Map([...featured, ...apps, ...browsers, ...others].map(tool => [tool.id, tool]));
    return { apps, consoles, browsers, featured, missing: [...missing.values()], others, byId };
  }

  async function checkExtensions() {
    const id = current?.id;
    // Looking at an editor's installed extensions is local: it works with the proxy down or before sign-in.
    if (!id || !data?.featured.some(tool => tool.extension)) return;
    if (extensionCheck?.id === id && extensionCheck.data === data) return;
    const snapshot = extensionCheck = { id, data };
    try {
      const connected = await invoke('apps_claude_extensions', { id });
      if (data !== snapshot.data || extensionCheck !== snapshot) return;
      for (const tool of data.featured) if (connected.includes(tool.id)) tool.connected = true;
      render();
    } catch (_) {
      if (extensionCheck === snapshot) extensionCheck = null;
    }
  }

  async function connectClaude(tool) {
    if (tool.xcode) {
      showTab('settings');
      $('xcodeHeading').focus({ preventScroll: true });
      $('xcodeCard').scrollIntoView({ block: 'start' });
      return;
    }
    if (!tool.extension || tool.connected || tool.connecting || loading || gateNeeded() || !current ||
        strictBusy.has(tool.id) || runs.get(tool.id)?.busy) return;
    const id = current.id;
    tool.connecting = true;
    tool.connectError = null;
    render();
    try {
      const connected = await invoke('apps_claude_extensions', { id, installFor: tool.id });
      if (!connected.includes(tool.id)) throw new Error('Расширение Claude не найдено после установки.');
      tool.connected = true;
    } catch (error) {
      const line = String(error?.message || error).split(/\r?\n/).find(line => line.trim());
      tool.connectError = { profile: id, text: line?.trim() || 'Не удалось подключить Claude.' };
    } finally {
      tool.connecting = false;
      render();
      if (strictReloadPending) load();
    }
  }

  async function load() {
    if (loading || data?.featured.some(tool => tool.connecting)) return loading;
    const disabling = strictReloadPending;
    strictReloadPending = null;
    const refresh = $('connectRefresh');
    const retry = $('connectRetry');
    refresh.setAttribute('aria-disabled', 'true');
    retry.setAttribute('aria-disabled', 'true');
    restartError = '';
    loading = Promise.allSettled([
      isMac ? null : invoke('connect_tools'),
      invoke('apps_catalogue'),
      isMac ? invoke('xcode_available').catch(() => null) : null,
    ]).then(([scan, catalogue, xcode]) => {
      if (!catalogue.value && (isMac || !scan.value)) throw catalogue.reason || scan.reason || new Error('Пустой список программ.');
      const focused = document.activeElement;
      const attr = ['data-launch', 'data-strict', 'data-app-connect'].find(name => focused.hasAttribute(name));
      const tool = attr && focused.getAttribute(attr);
      data = mergePrograms(scan.value, catalogue.value, xcode.value);
      loadError = scan.status === 'rejected' || catalogue.status === 'rejected' ? 'Удалось найти только часть программ.' : '';
      for (const item of data.byId.values()) {
        rememberStrict(item.id, item.strict, disabling?.has(item.id));
        if (item.via_antidex && !item.command && !runs.get(item.id)?.started && !runs.get(item.id)?.busy) {
          runs.set(item.id, { started: Date.now(), profile: item.via_antidex, runId: ++runSeq });
          watch(item.id);
        }
      }
      renderList();
      render();
      document.dispatchEvent(new Event('connect:loaded'));
      $('connectBody').hidden = false;
      $('connectFailure').hidden = true;
      if (tool) {
        const next = $('connectBody').querySelector(`[${attr}="${CSS.escape(tool)}"]:not(:disabled, [hidden])`);
        (next || refresh).focus({ preventScroll: true });
      } else if (focused === retry) refresh.focus();
      checkExtensions();
    }).catch(e => {
      loadError = `Не удалось найти программы. ${e?.message || e}`;
      if (!data) {
        $('connectFailureMsg').textContent = loadError;
        $('connectFailure').hidden = false;
      }
    }).finally(() => {
      refresh.removeAttribute('aria-disabled');
      retry.removeAttribute('aria-disabled');
      loading = null;
      renderExit();
    });
    renderExit();
    return loading;
  }

  // ---------- start and watch
  async function launch(requested, restart = false, restartToken = null) {
    // A network retry or a restart can outlive the scan that supplied the original card.
    const tool = data?.byId.get(requested.id);
    if (!tool || tool.path !== requested.path) return { status: 'cancelled' };
    if (!current || gateNeeded() || (isMac && !isMacClaude(tool))) return { status: 'cancelled' };
    const profile = current.id;
    const prev = runs.get(tool.id);
    if (prev?.busy || prev?.stopping || strictBusy.has(tool.id) || tool.connecting) return { status: 'cancelled' };
    if (tool.id === 'browser' && !tool.path) { showTab('profile'); $('installBtn')?.focus(); return { status: 'cancelled' }; }
    const known = tool.id !== 'browser' && !tool.id.startsWith('app:') && supportsStrict(tool);
    const asked = 'connectStrictAsked:' + tool.id;
    // A stop or a new launch may arrive while the profile or firewall is being checked.
    const cancelled = () => current?.id !== profile || gateNeeded() || prev?.stopping || runs.get(tool.id) !== prev
      || data?.byId.get(tool.id)?.path !== tool.path;
    if (tool.strict !== 'on' && needsStrict(tool.id)) {
      if (!confirm(`Строгий режим для ${tool.name} устарел (возможно, программа обновилась или изменился брандмауэр Windows).\n\nВосстановить строгий режим перед запуском?`)) {
        return { status: 'cancelled' };
      }
      if (!hasWorkingProfile()) await runCheck();
      if (cancelled()) return { status: 'cancelled' };
      if (!await setStrict(tool, true)) return { status: 'failed', error: strictErr.get(tool.id) };
    }
    if (known && tool.strict !== 'on' && !restart && !localStorage.getItem(asked)) {
      if (confirm(`Включить для ${tool.name} строгий режим?

Такие программы часть соединений отправляют мимо прокси, и твой настоящий IP может утечь. ` +
                  'В строгом режиме Windows не выпустит программу в интернет мимо прокси. Windows один раз спросит права администратора.')) {
        if (!hasWorkingProfile()) await runCheck();
        if (cancelled()) return { status: 'cancelled' };
        if (!await setStrict(tool, true)) return { status: 'failed', error: strictErr.get(tool.id) };
      }
      localStorage.setItem(asked, '1');
    }
    if (cancelled()) return { status: 'cancelled' };
    if (tool.strict === 'on') strictErr.delete(tool.id);
    if (tool.id === 'browser') {
      runs.set(tool.id, { busy: true, profile });
      render();
      try { await invoke('open_browser', { id: profile }); runs.set(tool.id, { profile, opened: true }); render(); return { status: 'started' }; }
      catch (e) { const error = launchErrorMessage(e); runs.set(tool.id, { error, profile }); render(); return { status: 'failed', error }; }
    }
    restartError = '';
    tool.connectError = null;
    clearTimeout(prev?.timer);
    runs.set(tool.id, { busy: true, profile });
    render();
    try {
      // If Cockpit Tools is installed on Windows, route Codex CLI and Antigravity CLI
      // through the Cockpit gateway so Cockpit auto-starts via the profile proxy.
      if (isWindows && window.cockpitGateway && data?.byId.get('cockpit')?.path
        && (tool.command === 'codex' || tool.command === 'agy')) {
        let gwErr = null;
        const gateway = window.cockpitGateway;
        const outcome = gateway.busy ? { status: 'busy' } : await gateway.launch(
          tool.command === 'codex' ? 'codex' : 'google',
          profile,
          { value: '' },
          (text, state) => { if (state === 'error') gwErr = text; },
        );
        if (outcome === false || outcome?.status === 'busy' || outcome?.status === 'cancelled') {
          keep(tool.id, prev);
          return { status: 'cancelled' };
        }
        // Older gateways report errors through the callback and return nothing on success.
        if (gwErr || (outcome !== undefined && outcome !== true && outcome?.status !== 'started')) {
          throw new Error(gwErr || outcome?.message || 'Не удалось запустить программу через Cockpit.');
        }
        if (current?.id === profile) network(null);
        runs.set(tool.id, { profile });
        render();
        return { status: 'started' };
      }
      const args = tool.command ? { tool: 'terminal', command: tool.command, restart: false }
        : { tool: tool.id, path: tool.path, restart, ...(restart && restartToken ? { restartToken } : {}) };
      const params = { id: profile, ...args };
      const r = tool.id === 'antigravity' || tool.command === 'agy'
        ? await antigravity.launch(tool.command === 'agy', 'connect_launch', params)
        : await invoke('connect_launch', params);
      if (r?.running && !tool.command) {
        keep(tool.id, prev);
        if (current?.id !== profile || gateNeeded()) return { status: 'cancelled' };
        const how = prev?.started
          ? (prev.profile !== profile ? 'через прокси другого профиля' : 'через прокси профиля')
          : 'без прокси';
        if (confirm(`${tool.name} уже открыт ${how}. Закрыть его и открыть снова через этот прокси?\nНесохранённое в нём может пропасть.`)) {
          return launch(tool, true, r.restart_token || null);
        }
        return { status: 'cancelled' };
      }
      if (r?.running !== false || !r.relay) throw new Error('Не удалось запустить программу через прокси.');
      if (current?.id === profile) network(null);
      if (showOnboarding() && acct.logged_in && acct.me?.active && subscriptionCountry(acct.me)) {
        localStorage.setItem(ONBOARDING_DONE, '1');
      }
      if (tool.command) {
        runs.set(tool.id, { profile });
        render();
        return { status: 'started' };
      }
      tool.running = false;
      tool.via_antidex = profile;
      runs.set(tool.id, { started: Date.now(), profile, runId: ++runSeq });
      render();
      watch(tool.id);
      return { status: 'started' };
    } catch (e) {
      const error = String(e?.message || e);
      if (current?.id === profile) network(e, () => launch(tool));
      if (prev?.started) { restartError = error; keep(tool.id, prev); } // still watched after a failed restart
      else { runs.set(tool.id, { error, profile }); render(); }
      return { status: 'failed', error };
    }
  }
  // puts back the run that was there before a start that did not happen, and watches it again
  function keep(id, prev) {
    if (prev && !prev.busy) { runs.set(id, prev); if (prev.started) watch(id); }
    else runs.delete(id);
    render();
  }

  let runSeq = 0;
  // every 3 s for the first half minute, then every 10 s; stops once the program has been closed
  function watch(id) {
    const run = runs.get(id);
    if (!run) return;
    invoke('connect_check', { tool: id }).then(t => {
      const r = runs.get(id);
      if (!r || r !== run) return;
      const tool = data?.byId.get(id);
      const strict = tool?.strict === 'on';
      if (t.foreign_proxy && !r.traffic?.foreign_proxy && r.profile === current?.id) {
        network({ code: 'foreign_proxy_detected', message: 'Программа подключилась к другому локальному прокси. Закрой её и проверь настройки подключения.' });
      } else if ((t.direct_count > 0 || (t.attempts > 0 && !strict))
        && !(r.traffic?.direct_count > 0 || (r.traffic?.attempts > 0 && !strict))
        && r.profile === current?.id) {
        network({
          code: 'direct_bypass_detected',
          message: t.direct_count > 0
            ? 'Программа выходит в сеть мимо прокси. Закрой её и включи строгий режим.'
            : 'Программа пытается выйти в сеть мимо прокси. Включи строгий режим.',
        });
      }
      r.trafficUnavailable = false;
      r.traffic = t;
      if (typeof CustomEvent === 'function' && typeof document.dispatchEvent === 'function') {
        document.dispatchEvent(new CustomEvent('connect:traffic', {
          detail: { tool: id, name: tool?.name || id, profile: r.profile, runId: r.runId, strict, traffic: t },
        }));
      }
      if (!t.alive && Date.now() - r.started > 8000) { render(); return; }   // closed (a launcher may exit at once)
      render();
      r.timer = setTimeout(() => watch(id), Date.now() - r.started < 30000 ? 3000 : 10000);
    }).catch(() => {
      if (runs.get(id) !== run) return;
      run.traffic = null;
      run.trafficUnavailable = true;
      render();
      run.timer = setTimeout(() => watch(id), 10000);
    });
  }

  // ---------- strict mode for every card shown at once: one Windows prompt for all of them
  const bulkTargets = () => [...$('connectBody').querySelectorAll('[data-tool]')]
    .filter(row => !row.closest('[hidden]') || row.closest('#connectBody') === row.closest('[hidden]')).map(row => data.byId.get(row.dataset.tool))
    .filter(tool => tool && supportsStrict(tool))
    // ordinary PC programs (a messenger, a game launcher) only when their own filter is chosen: cutting them off the
    // network by accident would be a nasty surprise
    .filter(tool => filter === 'pc' || !tool.id.startsWith('app:') || tool.ide || isBrowser(tool));
  let bulkBusy = false;
  function renderBulk() {
    const targets = data ? bulkTargets() : [];
    const allOn = targets.length && targets.every(tool => tool.strict === 'on');
    const button = $('connectStrictAll');
    button.hidden = !targets.length;
    button.textContent = bulkBusy ? 'Жду разрешения Windows…' : allOn ? 'Снять строгий режим со всех' : 'Строгий режим всем';
    button.dataset.on = allOn ? '' : '1';
    button.ariaDisabled = bulkBusy || !hasWorkingProfile() ? 'true' : null;
    button.title = hasWorkingProfile() ? `Карточек на экране: ${targets.length}. Windows один раз спросит права администратора.` : 'Сначала проверь выход прокси';
  }
  $('connectStrictAll').onclick = async () => {
    if (bulkBusy || !data || !hasWorkingProfile()) return;
    const on = $('connectStrictAll').dataset.on === '1';
    const targets = bulkTargets().filter(tool =>
      (tool.strict === 'on') !== on && !strictBusy.has(tool.id) && !runs.get(tool.id)?.busy && !tool.connecting);
    if (!targets.length) return;
    if (on && !confirm(`Включить строгий режим для ${targets.length} программ?\n\nОни будут выходить в интернет только через Antidex, даже если запустить их не отсюда. Windows один раз спросит права администратора.`)) return;
    bulkBusy = true;
    targets.forEach(tool => strictBusy.add(tool.id));
    render();
    let error = '';
    try {
      const items = targets.map(tool => ({ tool: tool.id, path: tool.path }));
      const result = await invoke('connect_strict_many', { items, on }).catch(e => {
        error = launchErrorMessage(e);
        return null;
      });
      // A scan already in flight may have read the rules before the Windows prompt.
      if (loading) await loading;
      for (const tool of targets) {
        applyStrictStatus(tool, result?.[tool.id] || 'unknown', on);
        strictErr.delete(tool.id);
      }
      const wanted = on ? 'on' : 'off';
      if (targets.some(tool => tool.strict !== wanted)) {
        // An extension install defers scans until the last connecting card finishes.
        strictReloadPending = new Set(on ? [] : targets.map(tool => tool.id));
        await load();
      }
    } finally {
      bulkBusy = false;
      targets.forEach(tool => strictBusy.delete(tool.id));
      render();
    }
    if (error) say(error, 'err');
  };

  async function stopProgram(tool) {
    const run = runs.get(tool.id);
    if (!run || run.stopping) return;
    run.stopping = true;
    render();
    try {
      await invoke('connect_stop', { tool: tool.id });
      if (runs.get(tool.id) === run) {
        clearTimeout(run.timer);
        runs.delete(tool.id);
      }
    } catch (e) {
      run.stopping = false;
      run.error = launchErrorMessage(e);
    }
    render();
  }

  // the filter row on the page (the sidebar only lists the app's sections)
  $('connectFilter').addEventListener('click', e => {
    const button = e.target.closest('button[data-filter]');
    if (!button) return;
    filter = button.dataset.filter;
    for (const other of $('connectFilter').children) {
      const on = other === button;
      other.classList.toggle('on', on);
      other.setAttribute('aria-pressed', String(on));
    }
    renderList();
    render();
  });

  // The result belongs to one profile and one attempt, including slow OS lookups.
  let networkRevision = 0, networkProfile = null, networkCode = null;
  const panel = $('launchNetwork');
  const stages = { account: 'Аккаунт', relay: 'Локальный порт', gateway: 'Шлюз', exit: 'Выход профиля',
    files: 'Файлы программы', spawn: 'Запуск', running: 'Проверка процесса', traffic: 'Соединения' };
  const routes = { direct: 'Напрямую', system_proxy: 'Системный прокси', profile: 'Прокси профиля', local: 'На устройстве' };

  async function network(error, retry) {
    const revision = ++networkRevision;
    const profile = networkProfile = current?.id;
    const code = networkCode = error?.code;
    const gateway = ['gateway_unavailable', 'gateway_connect_timeout', 'gateway_tls_failed',
      'gateway_ws_failed'].includes(code);
    let context = error ? await invoke('network_context').catch(() => null) : null;
    if (revision !== networkRevision || profile !== current?.id) return;
    const vpn = context?.vpn || (context?.system_proxy ? 'системный прокси' : '');
    const conflict = error && gateway && vpn;
    const state = !error ? 'ok' : conflict ? 'warn' : 'error';
    const detected = vpn ? ' · Обнаружен ' + vpn : '';
    panel.dataset.state = state;
    panel.hidden = false;
    $('launchSummary').textContent = !error ? 'Прокси профиля работает'
      : conflict ? 'Нет связи со шлюзом Antidex' + detected + '. Проверь правила подключения.'
      : (code === 'foreign_proxy_detected' || code === 'direct_bypass_detected' ? '' : 'Запуск остановлен. ') + launchErrorMessage(error);
    const again = $('launchRetry'), help = $('launchHelp'), log = $('launchLog');
    again.hidden = !error || !retry;
    again.disabled = false;
    again.onclick = async () => {
      if (current?.id !== profile || again.disabled) return;
      again.disabled = true;
      try { await retry(); } finally { again.disabled = false; }
    };
    help.hidden = !conflict;
    $('launchAdvice').hidden = $('launchEvents').hidden = true;
    help.setAttribute('aria-expanded', 'false');
    log.setAttribute('aria-expanded', 'false');
    help.onclick = () => {
      const advice = $('launchAdvice');
      advice.hidden = !advice.hidden;
      help.setAttribute('aria-expanded', String(!advice.hidden));
      advice.textContent = 'Проверь, разрешает ли ' + vpn + ' локальные соединения и защищённые подключения к шлюзу Antidex по HTTPS и WebSocket. Если сетью управляет организация, обратись к администратору. Отключать защиту VPN не нужно.';
    };
    log.onclick = async () => {
      const list = $('launchEvents');
      list.hidden = !list.hidden;
      log.setAttribute('aria-expanded', String(!list.hidden));
      if (list.hidden) return;
      list.textContent = 'Читаю журнал…';
      context ??= await invoke('network_context').catch(() => null);
      if (revision !== networkRevision || list.hidden) return;
      const events = await invoke('launch_diagnostics').catch(() => null);
      if (revision !== networkRevision) return;
      const lines = (events || []).slice(-12).reverse().map(event => [
        new Date(event.timestamp * 1000).toLocaleTimeString('ru-RU'), stages[event.stage],
        routes[event.transport], event.duration_ms + ' мс', event.code || 'Готово',
      ].join(' · '));
      if (context?.gateway_via_tunnel != null) lines.unshift(context.gateway_via_tunnel
        ? 'Есть маршрут к шлюзу через туннель' : 'Маршрут к шлюзу проходит вне туннеля');
      list.textContent = lines.join('\n') || 'Записей пока нет.';
    };
    if (error && panel.getClientRects().length) panel.scrollIntoView({ block: 'nearest' });
  }
  document.addEventListener('app:profile-changed', () => {
    if (networkProfile !== current?.id) { ++networkRevision; networkCode = null; panel.hidden = true; }
  });
  document.addEventListener('app:profile-check', () => {
    const check = profileChecks.get(current?.id);
    // A profile check says nothing about a running program's actual connections.
    if (!check || check.pending || networkCode === 'foreign_proxy_detected' || networkCode === 'direct_bypass_detected') return;
    if (check.done) network(null);
    else if (check.error) network({ code: check.code, message: check.error }, () => runCheck(false));
  });

  listen('connect:launched', ({ payload }) => {
    const id = payload?.tool, profile = payload?.profile;
    if (!id || !profile) return;
    const tool = data?.byId.get(id);
    if (tool) {
      tool.running = false;
      tool.via_antidex = profile;
      if (tool.command) {
        runs.set(id, { profile });
        render();
        return;
      }
    }
    const prev = runs.get(id);
    if (prev?.busy) return;
    clearTimeout(prev?.timer);
    runs.set(id, { started: Date.now(), profile, runId: ++runSeq });
    render();
    watch(id);
  }).catch(() => {});

  // the command palette starts programs too
  window.connectPrograms = {
    antigravity, network, shortcutPlan, applyShortcut,
    list: () => data ? [...data.apps, ...data.consoles, ...data.browsers].filter(tool => tool.path || tool.command) : [],
    launch: id => { const tool = data?.byId.get(id); if (tool) { showTab('connect'); launch(tool); } },
    // the one-screen home (claude-go.js): the scan, the groups, and a start that reports back instead of switching page
    ensure: () => data ? Promise.resolve() : load() || Promise.resolve(),
    // a fresh scan (a program was just installed by Antidex)
    reload: () => load() || Promise.resolve(),
    // the program card on the home (claude-go.js): what a program is, and its strict mode
    tool: id => data?.byId.get(id) || null,
    strict: async (id, on) => { const tool = data?.byId.get(id); if (!tool) return false; const ok = await setStrict(tool, on); return ok ? tool.strict : Promise.reject(new Error(strictErr.get(id) || 'Не удалось поменять строгий режим')); },
    groups: () => ({ apps: data?.apps || [], consoles: data?.consoles || [] }),
    start: async id => {
      const tool = data?.byId.get(id);
      if (!tool) throw new Error('Этой программы больше нет на компьютере.');
      const r = await launch(tool);
      if (r.status === 'cancelled') return 'cancelled';
      if (r.status !== 'started') throw new Error(r.error || 'Не удалось запустить программу через прокси.');
      return 'started';
    },
  };

  async function shortcutPlan(tool) {
    if (!current) throw new Error('Сначала выбери профиль.');
    const args = { id: current.id, card: tool.id, name: tool.name };
    const s = await invoke('shortcut_create', { ...args, action: 'inspect' });
    const shared = s.shared ? 'Общий ярлык Windows — оставили без изменений.' : '';
    const plan = (action, label, note) => ({ args, action, label, note: [note, shared].filter(Boolean).join(' ') });
    if (s.other_edition) return plan(null, 'Недоступно', 'Ярлык подключён в другом издании Antidex.');
    if (s.changed && !s.managed) return plan(null, 'Недоступно', 'Ярлык изменён или удалён. Мы его не трогали.');
    if (s.duplicate) return plan('migrate', 'Объединить ярлыки', 'Сохраним оба ярлыка и уберём дубль «(Antidex)».');
    if (s.reconnect) return plan('replace', 'Подключить заново', 'После обновления ярлык снова открывает программу напрямую.');
    if (s.managed) return plan('revert', s.created ? 'Убрать ярлык' : 'Вернуть ярлык', 'Запуск через Antidex.');
    if (s.original) return plan('replace', 'Заменить ярлык', 'Сохраним оригинал, имя и значок.');
    if (s.shared) return plan('create', 'Создать ярлык', 'Общий ярлык Windows не трогаем — создадим твой ярлык «(Antidex)» на рабочем столе.');
    return plan('create', 'Создать ярлык', 'На рабочем столе.');
  }

  async function applyShortcut(tool, plan) {
    if (current?.id !== plan.args.id || tool.id !== plan.args.card) throw new Error('Профиль изменился. Открой карточку заново.');
    if (plan.action === 'revert') {
      await invoke('revert_app_shortcut', { card: tool.id });
      tool.shortcut_managed = false;
      const cur = data?.byId.get(tool.id);
      if (cur) cur.shortcut_managed = false;
      render();
      return plan.label === 'Убрать ярлык' ? 'Ярлык убран.' : 'Исходный ярлык восстановлен.';
    }
    const result = await invoke('shortcut_create', { ...plan.args, action: plan.action });
    tool.shortcut_managed = !!result?.managed;
    const cur = data?.byId.get(tool.id);
    if (cur) cur.shortcut_managed = !!result?.managed;
    render();
    return 'Ярлык подключён к Antidex.' + (result.shared ? ' Общий ярлык Windows — оставили без изменений.' : '');
  }

  async function makeShortcut(tool) {
    try {
      const plan = await shortcutPlan(tool);
      if (!plan.action) { say(plan.note); return; }
      if (confirm(plan.label + ' для «' + tool.name + '»?\n' + plan.note)) say(await applyShortcut(tool, plan));
    } catch (error) { say(launchErrorMessage(error), 'err'); }
  }

  // ---------- events
  $('view-connect').addEventListener('click', e => {
    if (e.target.matches('input[data-strict][aria-disabled="true"]')) { e.preventDefault(); return; }
    const shortcut = e.target.closest('button[data-shortcut]');
    if (shortcut) { const tool = data?.byId.get(shortcut.dataset.shortcut); if (tool) makeShortcut(tool); return; }
    const get = e.target.closest('button[data-download]');
    if (get) {
      const tool = data?.missing.find(item => item.id === get.dataset.download);
      if (!tool || get.ariaDisabled === 'true') return;
      get.ariaDisabled = 'true';
      invoke('open_link', { url: tool.site, id: current?.id || null })
        .then(() => { downloadedAt = Date.now(); say(`Сайт ${tool.name} открыт в браузере профиля. Установи программу и вернись сюда.`); })
        .catch(error => say(launchErrorMessage(error), 'err'))
        .finally(() => { get.ariaDisabled = null; });
      return;
    }
    const halt = e.target.closest('button[data-stop]');
    if (halt) { const tool = data?.byId.get(halt.dataset.stop); if (tool && halt.ariaDisabled !== 'true') stopProgram(tool); return; }
    const b = e.target.closest('button[data-launch], button[data-app-connect]');
    if (!b || b.ariaDisabled === 'true') return;
    const tool = data.byId.get(b.dataset.launch || b.dataset.appConnect);
    if (b.dataset.appConnect) connectClaude(tool);
    else launch(tool);
  });
  $('view-connect').addEventListener('change', e => {
    const box = e.target.closest('input[data-strict]');
    if (!box) return;
    const tool = data.byId.get(box.dataset.strict);
    if (tool) setStrict(tool, box.checked);
  });
  $('connectSearch').addEventListener('input', () => {
    renderList();
    render();
  });
  $('connectRefresh').onclick = $('connectRetry').onclick = load;
  $('connectGateBtn').onclick = () => {
    const gate = gateNeeded();
    if (gate === 'country' && proxyWaitingText(acct.me)) refreshAccount();
    else if (current && !gate) runCheck();
    else if (!current && !gate && showOnboarding()) prepareFirstProfile();
    else showTab('profile');
  };
  steps[0].onclick = startLogin;
  $('connectSignInCancel').onclick = () => { cancelLogin(); steps[0].focus(); };
  $('connectSteps').addEventListener('keydown', event => {
    if (event.key === 'Escape' && loginWaiting()) { event.stopPropagation(); cancelLogin(); }
  });
  document.addEventListener('app:login-status', renderSteps);
  steps[1].onclick = () => window.openAccountSetup();
  steps[2].onclick = () => {
    const target = !$('connectBody').hidden ? $('connectSearch') : !$('connectFailure').hidden ? $('connectRetry') : $('connectRefresh');
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: 'nearest' });
  };
  function sync() {
    if ($('view-connect').hidden) return;
    render();
    checkExtensions();
  }
  // back from installing a program found here: look again, so it moves up with a start button
  let downloadedAt = 0;
  window.addEventListener('focus', () => {
    if (!downloadedAt || Date.now() - downloadedAt < 15000 || $('view-connect').hidden) return;
    downloadedAt = 0;
    load();
  });
  document.addEventListener('app:tab-changed', e => {
    if (e.detail !== 'connect') return;
    if (!data && !loadError) load();
    else sync();
  });
  document.addEventListener('app:profile-changed', sync);
  document.addEventListener('app:profile-check', sync);
  document.addEventListener('app:account-changed', prepareFirstProfile);
  // the main screen: it is open when the app starts, so the programs are looked up right away
  if (!$('view-connect').hidden) load();
})();
