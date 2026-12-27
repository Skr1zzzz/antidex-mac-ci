// «Инструменты ИИ»: локальный парсер 2FA/CDK, запуск Cockpit Tools и активация ключа Antidex.
(() => {
  const view = $('view-shop');
  const tabs = ['parser', 'orders'];
  const tabsBar = $('shopTabs');
  const input = $('shopInput');
  const results = $('shopResults');
  const summary = $('shopSummary');
  const redeemBtn = $('shopRedeemKey');
  const cockpit = $('shopOpenCockpit');
  const gateway = window.cockpitGateway;
  const cockpitBox = $('shopCockpitBox');
  const cockpitStatus = $('shopCockpitStatus');
  const cockpitRetry = $('shopCockpitRetry');
  const gatewayBar = $('shopGatewayBar');
  const gatewayStatus = $('shopGatewayStatus');
  const codexEffort = $('shopCodexEffort');
  const codexLaunch = $('shopCodexLaunch');
  const googleLaunch = $('shopGoogleLaunch');
  const cliStatus = $('shopCliStatus');
  const googleCheck = $('shopGoogleCheck');
  const googleStatus = $('shopGoogleStatus');
  const googleResults = $('shopGoogleResults');
  const googleStep = $('shopGoogleStep');
  const googleInstruction = $('shopGoogleInstruction');
  const googleReady = $('shopGoogleReady');
  const googleCancel = $('shopGoogleCancel');
  const activatedCdks = new Set();
  const checkedCdkSteps = new Map();
  let pane = 'parser';
  let revision = 0;
  let parsed = null;
  let ordersRequest = null, ordersRevision = 0;
  let cancelledOrdersSwitch = null;
  let clock = null;
  let account = accountKey();
  // Row nodes are disposable. The operation itself is the token for all its async work.
  const loginRows = new Map();
  const completedEmails = new Set();
  const usedLoginIds = new Set();
  const cockpitCodexState = new Map();
  let cockpitCodexScan = 0;
  function refreshCockpitCodex() {
    if (!isWindows || !loginRows.size) return;
    const req = ++cockpitCodexScan;
    Promise.resolve().then(() => invoke('cockpit_accounts', { platform: 'codex', refresh: false, id: null }))
      .then(group => {
        if (req !== cockpitCodexScan || !Array.isArray(group?.accounts)) return;
        cockpitCodexState.clear();
        for (const a of group.accounts) {
          if (typeof a?.email === 'string' && a.email.trim()) {
            cockpitCodexState.set(emailKey(a.email), { authError: !!a.quota?.auth_error, active: !!a.active });
          }
        }
        renderLogins();
      })
      .catch(() => {});
  }
  const closedSessions = new Set();
  const loginResults = new Map();
  const securityUrl = new URL('https://chatgpt.com/#settings/Security');
  const checkLoginResult = 'Проверь результат входа в Cockpit Tools.';
  let activeLogin = null;
  let loginListener = null;

  const manualChecks = new Map([
    ['phone_required', 'Номер телефона'],
    ['sms_code_required', 'Код из СМС'],
    ['captcha_required', 'Проверка CAPTCHA'],
    ['email_code_required', 'Код из письма'],
    ['totp_required', 'Код 2FA'],
    ['totp_manual', 'Ручной ввод 2FA'],
  ]);

  function node(tag, className, text) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text != null) n.textContent = text;
    return n;
  }

  function icon(name) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    const use = document.createElementNS(ns, 'use');
    svg.classList.add('icon');
    svg.setAttribute('aria-hidden', 'true');
    use.setAttribute('href', '#i-' + name);
    svg.append(use);
    return svg;
  }

  function button(label, action, className = '', glyph) {
    const b = node('button', 'btn ' + className, label);
    b.type = 'button';
    if (glyph) b.prepend(icon(glyph));
    b.onclick = () => action(b);
    return b;
  }

  function note(target, text = '', state = '') {
    if (!target) return;
    target.textContent = text;
    target.dataset.state = state;
  }

  function busy(b, value) {
    b.disabled = value;
    b.setAttribute('aria-busy', String(value));
  }

  function row(title, detail, className = '') {
    const item = node('div', 's-row ' + className);
    const copy = node('div', 's-copy');
    const sub = node('div', 's-sub', detail);
    const actions = node('div', 'row-actions');
    const status = node('div', 'shop-note');
    status.setAttribute('role', 'status');
    copy.append(node('div', 's-title', title), sub);
    item.append(copy, actions, status);
    return { item, copy, sub, actions, status };
  }

  // Never put credentials, invoices or raw IPC errors into HTML, tooltips or logs.
  async function writeClipboard(text) {
    if (!text) return false;
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }

  async function copyText(text, status, message) {
    const request = revision;
    const copied = await writeClipboard(text);
    if (request === revision) note(status, copied ? message : 'Нет доступа к буферу обмена. Повтори попытку.', copied ? 'ok' : 'error');
  }

  function profileId() {
    return current && !gateNeeded() ? current.id : null;
  }

  // Match the parser's eq_ignore_ascii_case without merging distinct Unicode addresses.
  function emailKey(email) {
    return email.replace(/[A-Z]/g, letter => letter.toLowerCase());
  }

  function errorMessage(error, fallback) {
    const message = typeof error === 'string' ? error : error?.message;
    return (typeof message === 'string' && message.trim()) || fallback;
  }

  // A manual check may be reported only once. Keep it through stop attempts and retries.
  function activeNotice(login) {
    if (!login.stopping && !login.stopFailed) return login.notice;
    const message = login.stopping ? 'Останавливаем вход…'
      : 'Не удалось подтвердить остановку входа. Нажми «Отмена» ещё раз.';
    if (login.notice?.state === 'warn') return { ...login.notice, message: login.notice.message + '\n' + message };
    return { message, state: login.stopping ? '' : 'error' };
  }

  // Keep a way back to the active row in a long list, and a way to stop if parsing fails.
  const loginShortcut = node('button', 'shop-link shop-login-shortcut');
  loginShortcut.type = 'button';
  loginShortcut.hidden = true;
  loginShortcut.onclick = () => {
    if (!activeLogin) return;
    const row = !activeLogin.discard && loginRows.get(activeLogin.key);
    if (row) row.cancelBtn.focus();
    else cancelLogin(activeLogin);
  };
  results.before(loginShortcut);

  function renderLogins() {
    const active = activeLogin;
    const owner = active && !active.discard && loginRows.get(active.key);
    const confirming = active?.phase === 'confirming';
    loginShortcut.hidden = !active;
    if (active) {
      loginShortcut.disabled = active.stopping || confirming;
      loginShortcut.textContent = confirming ? 'Проверяем вход в Cockpit…'
        : active.stopping ? 'Останавливаем вход в Cockpit…'
        : owner ? `Показать активную строку · ${owner.index}`
        : active.stopFailed ? 'Не удалось остановить вход. Повторить отмену' : 'Отменить вход в Cockpit';
    }
    for (const [key, row] of loginRows) {
      const { item, btn, cancelBtn, status, oauthBox, oauthInput, oauthGo, cockpitBadge } = row;
      const own = row === owner;
      const cc = cockpitCodexState.get(key);
      const done = completedEmails.has(key) || !!cc;
      const result = own ? activeNotice(active) : loginResults.get(key);
      row.focusBtn.hidden = own
        ? !active.showFocus || !['polling', 'manual'].includes(active.phase)
        : !result?.showFocus || result.id !== profileId();
      const manualOnly = own && active.phase === 'manual';
      const canPaste = manualOnly || (own && active.phase === 'polling');
      const retry = manualOnly || result?.retry;
      item.classList.toggle('shop-login-active', own);
      if (cockpitBadge) {
        cockpitBadge.hidden = !cc;
        if (cc) {
          cockpitBadge.textContent = cc.authError ? 'В Cockpit · слетела авторизация' : cc.active ? 'В Cockpit · активен' : 'В Cockpit';
          cockpitBadge.dataset.state = cc.authError ? 'error' : 'ok';
        }
      }
      const label = retry ? 'Проверить ещё раз' : done ? 'Войти повторно' : 'В Cockpit';
      if (btn.textContent !== label) {
        btn.textContent = label;
        btn.prepend(icon(done || retry ? 'refresh-cw' : 'play'));
      }
      btn.disabled = !!active && !manualOnly;
      btn.setAttribute('aria-busy', String(own && !manualOnly));
      cancelBtn.hidden = !own || confirming;
      cancelBtn.disabled = cancelBtn.hidden || active.stopping;
      oauthBox.hidden = oauthGo.disabled = !canPaste;
      if (!own || active.stopping || active.sessionId !== null) oauthInput.value = '';
      else if (active.draft) {
        oauthInput.value = active.draft;
        active.draft = '';
      }
      const { message = '', state = '', heading } = result || {};
      if (status.textContent !== (heading ? heading + ' ' : '') + message) {
        status.textContent = message;
        if (heading) status.prepend(node('strong', '', heading), ' ');
      }
      status.dataset.state = state;
    }
  }

  function loginNote(login, message, state = '', heading) {
    login.notice = { message, state, heading };
    renderLogins();
  }

  function stopPolling(login) {
    clearTimeout(login.timer);
    clearTimeout(login.timeout);
  }

  // Stop automatic discovery, including late replies, without closing the manual form.
  function waitForManualLink(login, message) {
    stopPolling(login);
    login.phase = 'manual';
    loginNote(login, message, 'error');
  }

  function finishLogin(login, message, state = '', retry = false) {
    if (activeLogin !== login) return;
    stopPolling(login);
    clearTimeout(login.stopTimer);
    login.draft = '';
    login.acc = null;
    if (login.sessionId !== null) closedSessions.add(login.sessionId);
    activeLogin = null;
    if (!login.discard) {
      loginResults.set(login.key, { message, state, retry });
      if (state === 'ok') completedEmails.add(login.key);
    }
    renderLogins();
  }

  function onLoginStatus({ payload }) {
    if (typeof payload?.email !== 'string') return;
    const { session_id, stage, message } = payload;
    if (!Number.isSafeInteger(session_id)) return;
    const key = emailKey(payload.email);
    const poolResult = stage === 'pool_updated' || stage === 'pool_warning';
    if (poolResult && closedSessions.has(session_id)) {
      // Only a confirmed row can receive one follow-up, including after a re-render.
      const result = loginResults.get(key);
      if (result?.poolSession !== session_id || result.id !== profileId()) return;
      delete result.poolSession;
      const warning = stage === 'pool_warning';
      result.state = warning ? 'warn' : 'ok';
      result.message = message || (warning
        ? 'Аккаунт добавлен в Cockpit, но не удалось автоматически добавить его в пул Native API. Включи его в Cockpit Tools.'
        : 'Аккаунт добавлен в Cockpit и включён в пул Native API.');
      renderLogins();
      refreshCockpitCodex();
      document.dispatchEvent(new Event('cockpit:pool-changed'));
      return;
    }
    const login = activeLogin;
    if (!login || key !== login.key) return;
    if (login.sessionId === null) {
      // Only opening can be shown provisionally. Never stop or finish a session
      // on the strength of an email match. The start response owns the ID.
      if (login.phase !== 'starting' || closedSessions.has(session_id)) return;
      login.early.push(payload);
      if (stage === 'opening' && !login.stopping) loginNote(login, message || 'Открываем окно входа…');
      return;
    }
    if (session_id !== login.sessionId || poolResult) return;
    if (stage !== 'opening' && stage !== 'error' && stage !== 'cancelled') {
      login.draft = '';
      login.acc = null;
      if (login.expectedLoginId !== null) usedLoginIds.add(login.expectedLoginId);
    }
    if (stage === 'done') {
      finishLogin(login, message || 'Аккаунт добавлен в Cockpit Tools.', 'ok');
      const result = loginResults.get(login.key);
      if (!login.discard && result && login.id === profileId() && login.account === accountKey()) {
        result.id = login.id;
        result.poolSession = session_id;
        gateway.focus().then(focused => {
          if (focused || loginResults.get(login.key) !== result) return;
          result.showFocus = true;
          renderLogins();
        });
      }
      return;
    }
    if (stage === 'cancelled') return finishLogin(login, message || 'Вход отменён.');
    if (stage === 'error') {
      const reason = message || 'Не удалось завершить вход в Cockpit.';
      if (!login.draft || login.stopping) return finishLogin(login, reason, 'error');
      closedSessions.add(session_id);
      login.sessionId = null;
      return waitForManualLink(login, reason);
    }
    if (login.phase === 'confirming') return;
    if (stage === 'waiting_cockpit') {
      // Rust has committed to delivery. Allow its 30 s confirmation deadline
      // plus cleanup, but recover even if the terminal event never arrives.
      login.phase = 'confirming';
      login.stopping = false;
      login.timeout = setTimeout(() => finishLogin(login, checkLoginResult), 35_000);
    }
    // A successful 2FA copy already names the field. Treat it like the login
    // and password hints so cancellation never keeps a stale paste instruction.
    const heading = manualChecks.get(stage);
    if (heading && !message?.startsWith(heading + ' ')) {
      loginNote(login, message || 'Заверши проверку в окне браузера.', 'warn', heading);
    } else if (!login.stopping) {
      login.stopFailed = false;
      loginNote(login, message || 'Выполняем вход…');
    }
  }

  async function stopSession(login) {
    const { sessionId } = login;
    // A pending start may still fail because another session owns the slot.
    // Leave stopping set until the start response identifies our reservation.
    if (sessionId === null) return;
    let stopped;
    try {
      stopped = await invoke('cockpit_auto_login_stop', { sessionId });
    } catch { /* Keep cancellation available until a stop or a terminal event is confirmed. */ }
    if (activeLogin !== login) return;
    if (login.phase === 'confirming') return;
    if (stopped === false) return finishLogin(login, checkLoginResult);
    // Let Rust clean up first, but don't block every row if the final event is lost.
    if (stopped === true) {
      login.stopTimer = setTimeout(() => finishLogin(login, 'Отмена запрошена. Проверь окно браузера.'), 2500);
      return;
    }
    login.stopping = false;
    login.stopFailed = true;
    renderLogins();
  }

  function cancelLogin(login) {
    if (activeLogin !== login || login.stopping || login.phase === 'confirming') return;
    login.draft = '';
    if (login.phase === 'polling' || login.phase === 'manual' || login.phase === 'checking') {
      return finishLogin(login, 'Ожидание ссылки отменено.');
    }
    login.stopping = true;
    login.stopFailed = false;
    renderLogins();
    return stopSession(login);
  }

  function discardLogins() {
    completedEmails.clear();
    loginResults.clear();
    cockpitCodexState.clear();
    ++cockpitCodexScan;
    if (activeLogin) {
      activeLogin.discard = true;
      activeLogin.acc = null;
      cancelLogin(activeLogin);
    }
  }

  function currentLogin(login, ...phases) {
    if (activeLogin !== login || !phases.includes(login.phase) || login.stopping) return false;
    if (login.id === profileId() && login.account === accountKey()) return true;
    cancelLogin(login);
    return false;
  }

  async function launchLogin(login, authUrl, expectedLoginId) {
    if (!currentLogin(login, 'polling', 'manual')) return;
    stopPolling(login);
    // Discovery may finish while the user is pasting a different link.
    const draft = authUrl || login.draft || loginRows.get(login.key)?.oauthInput.value || '';
    login.phase = 'starting';
    login.expectedLoginId = expectedLoginId;
    login.early = [];
    loginNote(login, 'Запускаем новую сессию браузера…');
    try {
      const { acc } = login;
      const sessionId = await invoke('cockpit_auto_login_start', {
        id: login.id, email: acc.email, authUrl, expectedLoginId,
        password: acc.password || null, totpSecret: acc.totp_secret || null,
      });
      if (activeLogin !== login) return;
      if (!Number.isSafeInteger(sessionId)) throw new Error();
      login.sessionId = sessionId;
      // Rust reserves the session before validating the pasted URL.
      login.draft = login.stopping ? '' : draft;
    } catch (error) {
      if (activeLogin !== login) return;
      const message = errorMessage(error, 'Не удалось запустить вход в Cockpit Tools.');
      if (!login.stopping && draft) return waitForManualLink(login, message);
      return finishLogin(login, message, message === 'Вход отменён.' ? '' : 'error');
    }
    login.phase = 'running';
    // Keep an early waiting_cockpit even if a terminal event followed it.
    const early = login.early.filter(payload => payload.session_id === login.sessionId);
    login.early = null;
    for (const payload of early) onLoginStatus({ payload });
    if (activeLogin !== login) return;
    if (login.stopping) return stopSession(login);
    if (currentLogin(login, 'running') && !early.length) loginNote(login, 'Ожидаем входа в браузере…');
  }

  async function pollLogin(login) {
    if (!currentLogin(login, 'polling')) return;
    let pending;
    try {
      pending = await invoke('cockpit_pending_oauth');
    } catch (error) {
      if (!currentLogin(login, 'polling')) return;
      return waitForManualLink(login, errorMessage(error, 'Не удалось проверить ссылку. Проверь, открыт ли Cockpit Tools.'));
    }
    if (!currentLogin(login, 'polling')) return;
    if (!login.prepared && !pending?.available) {
      try {
        const active = () => currentLogin(login, 'polling');
        const result = await gateway.ensureCockpit(login.id, 'oauth', text => loginNote(login, text), active);
        if (!active()) return;
        if (result.cancelled) return finishLogin(login, 'Запуск отменён.');
        login.prepared = true;
        login.showFocus = result.focused === false;
        if (result.pending) pending = result.pending;
      } catch (error) {
        if (!currentLogin(login, 'polling')) return;
        return finishLogin(login, errorMessage(error, 'Не удалось запустить Cockpit Tools.'), 'error');
      }
    }
    const id = pending?.login_id;
    if (pending?.available === true && typeof id === 'string' && id && id === id.trim() && !usedLoginIds.has(id)
      && (pending.expires_in == null || pending.expires_in > 0)) {
      return launchLogin(login, null, id);
    }
    const message = usedLoginIds.has(id)
      ? 'Эта ссылка уже использована. Открой новый запрос OAuth в Cockpit Tools — ссылка подхватится сама…'
      : 'Ждём ссылку из Cockpit Tools… Нажми «+ Добавить аккаунт» → «OAuth авторизация» (или «Авторизовать повторно»).';
    if (login.notice.state !== 'error' && login.notice.message !== message) loginNote(login, message);
    login.timer = setTimeout(() => pollLogin(login), 1200);
  }

  async function beginLogin(acc, key) {
    if (!isWindows) return;
    if (activeLogin && (activeLogin.key !== key || !currentLogin(activeLogin, 'manual'))) return;
    // A retry gets a new identity so a pending read from the previous attempt cannot win.
    const login = { key, acc, id: profileId(), account: accountKey(), phase: 'checking', sessionId: null, stopping: false };
    activeLogin = login;
    if (!login.id) return finishLogin(login, 'Сначала настрой подключение в разделе «Прокси».', 'error');
    loginNote(login, 'Проверяем подключение к Cockpit Tools…');
    try {
      await (loginListener ??= listen('cockpit-login:status', onLoginStatus));
    } catch {
      loginListener = null;
      return finishLogin(login, 'Не удалось подключиться к событиям входа. Повтори проверку.', 'error', true);
    }
    if (!currentLogin(login, 'checking')) return;
    login.phase = 'polling';
    login.timeout = setTimeout(() => {
      if (currentLogin(login, 'polling')) {
        waitForManualLink(login, 'За минуту новая ссылка не появилась. Вставь её вручную или повтори проверку.');
      }
    }, 60_000);
    loginNote(login, 'Проверяем ссылку в Cockpit Tools…');
    return pollLogin(login);
  }

  function webUrl(raw) {
    if (typeof raw !== 'string' || !/^https:\/\//i.test(raw) || /[\s\\]/.test(raw)) return null;
    try {
      const url = new URL(raw);
      if (url.username || url.password) return null;
      if (url.protocol === 'https:') return url;
    } catch { /* Invalid links are inert. */ }
    return null;
  }

  function linkError() {
    return browserReady
      ? 'Не удалось открыть ссылку. Проверь подключение в разделе «Прокси».'
      : 'Установи браузер Antidex в разделе «Программы».';
  }

  function linkButton(text, url, status, className = '', guard, reminder = '') {
    const b = button(text, async () => {
      const request = revision;
      const isCurrent = guard ?? (() => request === revision);
      if (!isCurrent()) return;
      const id = profileId();
      if (!id) return note(status, 'Сначала настрой подключение в разделе «Прокси».', 'error');
      busy(b, true);
      note(status, 'Открываем в браузере Antidex…');
      try {
        await invoke('open_link', { id, url: url.href });
        if (isCurrent() && id === profileId()) {
          const hint = url.href === securityUrl.href ? 'проверь email аккаунта перед сменой данных.' : reminder;
          note(status, 'Открыто в браузере Antidex' + (hint ? ' — ' + hint : '.'), 'ok');
        }
      } catch {
        if (isCurrent() && id === profileId()) note(status, linkError(), 'error');
      } finally {
        if (isCurrent() && id !== profileId()) note(status);
        busy(b, false);
      }
    }, className);
    b.append(icon('external-link'));
    b.disabled = !url;
    b.title = url ? `Открыть ${url.hostname} в браузере Antidex` : 'Некорректная ссылка';
    return b;
  }

  // Google reports and their links belong to one profile and account, independently of the parser.
  let googleRevision = 0;
  let googleProfile = null;
  const googleVerdicts = new Map([
    ['ready', 'Готов к Antigravity'],
    ['trial', 'Пробное предложение'],
    ['blocked_age', 'Нужно подтвердить 18+'],
    ['free_tier', 'Starter Quota'],
  ]);

  let googleSession = null, googleListener = null;
  const closedMessage = 'Окно браузера закрыто. Запусти проверку заново.';

  async function cancelGoogle(sessionId) {
    try { await invoke('google_check_cancel', { sessionId }); }
    catch { /* A closed or expired session may already have been removed. */ }
  }

  function endStep() {
    clearTimeout(googleSession?.timer);
    googleSession = null;
    googleStep.hidden = true;
    googleInstruction.textContent = '';
    googleCheck.hidden = false;
    busy(googleCheck, false);
  }

  function resetGoogle() {
    const session = googleSession;
    ++googleRevision;
    googleProfile = profileId();
    googleResults.hidden = true;
    googleResults.replaceChildren();
    note(googleStatus);
    endStep();
    if (session?.phase === 'waiting') return cancelGoogle(session.id);
  }

  function googleClosed({ payload }) {
    const session = googleSession;
    if (!session) return;
    if (session.phase === 'opening') {
      // The window can close before the command returns its session ID.
      session.closed.add(payload.session_id);
    } else if (session.phase === 'waiting' && session.id === payload.session_id) {
      endStep();
      note(googleStatus, closedMessage);
    }
  }

  function googleAction(label, url, isCurrent, email) {
    const actions = node('div', 'row-actions');
    const status = node('span', 'shop-note');
    status.setAttribute('role', 'status');
    const reminder = email ? 'проверь, что в браузере выбран email ' + email + '.' : '';
    const open = linkButton(label, url, status, 'primary', isCurrent, reminder);
    if (email) {
      open.setAttribute('aria-label', label + ' для ' + email);
      note(status, 'В браузере проверь, что выбран email ' + email + '.');
    }
    actions.append(open, status);
    return actions;
  }

  function googleRow(acc, isCurrent) {
    const item = node('div', 'shop-google-row');
    const head = node('div', 'shop-google-head');
    const limited = acc.age_status === 'verified' && acc.limited18 === true;
    const badge = node('span', 'shop-google-badge', limited ? 'Ограничение Google One 18+'
      : googleVerdicts.get(acc.verdict) || 'Требует проверки');
    badge.dataset.verdict = limited ? 'limited' : acc.verdict;
    head.append(node('bdi', 's-title', acc.email), badge);
    const age = limited ? 'Возраст подтверждён, но Google One ещё ограничивает ИИ'
      : acc.age_status === 'verified' ? 'Возраст 18+ подтверждён'
      : acc.age_status === 'required' ? '' : 'Статус 18+ неизвестен';
    const details = [age, acc.plan || acc.subscription || (acc.in_cockpit && acc.cockpit_plan)].filter(Boolean);
    item.append(head);
    if (details.length) item.append(node('div', 'shop-note', details.join(' · ')));
    // Never carry an account index from the temporary profile into the regular browser.
    if (acc.age_status !== 'verified' && acc.verdict === 'blocked_age' && acc.email
        && acc.verify_url === 'https://myaccount.google.com/age-verification') {
      item.append(googleAction('Подтвердить 18+', new URL(acc.verify_url), isCurrent, acc.email));
    }
    return item;
  }

  function discoveredGoogle(discovered, isCurrent) {
    const details = node('details', 'shop-google-details');
    const list = node('ul', 'shop-google-discovered');
    details.append(node('summary', '', 'Найдено на этом ПК · ' + discovered.length), list);
    for (const acc of discovered) {
      const row = node('li', 'shop-google-discovered-row');
      const copy = node('div', 'shop-google-discovered-copy');
      copy.append(node('bdi', 's-title', acc.email), node('div', 'shop-note', acc.source));
      const badge = node('span', 'shop-google-badge', acc.in_cockpit ? 'В Cockpit' : 'Не в Cockpit');
      badge.dataset.inCockpit = String(acc.in_cockpit);
      row.append(copy, badge);
      list.append(row);
    }
    if (discovered.some(acc => !acc.in_cockpit)) {
      const status = node('div', 'shop-note');
      status.setAttribute('role', 'status');
      const open = button('Открыть Cockpit Tools', async btn => {
        if (!isCurrent() || btn.disabled || launching) return;
        busy(btn, true);
        try {
          if (cockpit.hidden || cockpit.disabled || selectedProfile !== profileId()) {
            note(status, 'Ищем Cockpit Tools…');
            const found = await scanCockpit(true);
            if (!isCurrent() || found == null || launching) return note(status);
            if (!found) {
              return note(status, 'Не удалось найти Cockpit Tools. Проверь установку программы.', 'error');
            }
          }
          await launchCockpit((message, state) => {
            if (isCurrent()) note(status, message, state);
          });
        } finally {
          busy(btn, false);
        }
      }, '', 'play');
      details.append(open, status);
    }
    return details;
  }

  function renderGoogleReport({ accounts, discovered, hub, note: message, local_only: localOnly }, isCurrent) {
    if (!Array.isArray(accounts) || (discovered != null && !Array.isArray(discovered))) throw new Error();
    const rows = document.createDocumentFragment();
    note(googleStatus);
    if (accounts.length) {
      for (const acc of accounts) rows.append(googleRow(acc, isCurrent));
    } else {
      if (hub) {
        const tier = hub.user_tier_name || hub.user_tier || 'Тариф неизвестен';
        const n = hub.models;
        const models = n % 100 >= 11 && n % 100 <= 14 ? 'моделей'
          : n % 10 === 1 ? 'модель' : [2, 3, 4].includes(n % 10) ? 'модели' : 'моделей';
        rows.append(node('div', 'shop-google-hub', `Antigravity Hub · ${tier} · ${n} ${models}`));
      }
      if (localOnly) note(googleStatus, message || 'Показаны только локальные данные. Статус 18+ не проверен.');
      else rows.append(node('div', 'shop-note', 'В открытом окне браузера не было активного входа Google. Войди и нажми «Проверить», чтобы узнать статус 18+.'));
    }
    if (discovered?.length) rows.append(discoveredGoogle(discovered, isCurrent));
    googleResults.replaceChildren(rows);
    googleResults.hidden = !!localOnly && !accounts.length && !hub && !discovered?.length;
  }

  function googleCheckError(error) {
    const reason = errorMessage(error, '');
    switch (reason) {
      case 'Проверка Google уже запущена.':
        return 'Заверши проверку в открытом окне Google и повтори попытку.';
      case 'Браузер Antidex ещё не скачан.':
        return 'Установи браузер Antidex в разделе «Программы».';
      case 'Окно проверки Google закрыто или недоступно.':
        return 'Окно проверки Google закрыто. Запусти проверку ещё раз.';
      default:
        return reason || 'Не удалось проверить аккаунты Google. Проверь подключение профиля и повтори попытку.';
    }
  }

  googleCheck.onclick = async () => {
    if (googleCheck.disabled || googleSession) return;
    resetGoogle();
    const id = googleProfile;
    if (!id) return note(googleStatus, 'Сначала выбери профиль и настрой подключение в разделе «Прокси».');
    const request = googleRevision, owner = accountKey();
    const isCurrent = () => request === googleRevision && id === profileId() && owner === accountKey();
    const session = googleSession = { phase: 'opening', closed: new Set(), isCurrent };
    busy(googleCheck, true);
    note(googleStatus, 'Открываю браузер Antidex…');
    try {
      await (googleListener ??= listen('google-check:closed', googleClosed).catch(error => {
        googleListener = null;
        throw error;
      }));
      if (!isCurrent()) return;
      const result = await invoke('google_check_open', { id });
      if (!isCurrent()) return cancelGoogle(result.session_id);
      session.id = result.session_id;
      session.phase = 'waiting';
      if (session.closed.has(session.id)) {
        endStep();
        return note(googleStatus, closedMessage);
      }
      session.local = !result.browser_opened;
      session.note = result.note;
      // The backend expires idle sessions without a manual-close event.
      session.timer = setTimeout(() => {
        if (googleSession !== session || session.phase !== 'waiting') return;
        resetGoogle();
        note(googleStatus, 'Время ожидания истекло. Запусти проверку заново.');
      }, 5 * 60_000);
      googleInstruction.textContent = session.local
        ? result.note || 'Не удалось открыть браузер. Можно посмотреть данные с этого компьютера.'
        : 'Войди в нужный Google-аккаунт в открывшемся окне браузера Antidex, затем нажми кнопку ниже.';
      googleReady.textContent = session.local ? 'Показать локальные данные' : 'Готово — проверить';
      googleCancel.hidden = session.local;
      googleStep.hidden = false;
      googleCheck.hidden = true;
      note(googleStatus);
      googleReady.focus({ preventScroll: true });
    } catch (error) {
      if (!isCurrent()) return;
      endStep();
      note(googleStatus, googleCheckError(error), 'error');
    }
  };

  googleCancel.onclick = () => {
    if (googleSession?.phase !== 'waiting') return;
    const pending = resetGoogle();
    googleCheck.focus({ preventScroll: true });
    return pending;
  };

  googleReady.onclick = async () => {
    const session = googleSession;
    if (session?.phase !== 'waiting' || !session.isCurrent()) return;
    session.phase = 'running';
    clearTimeout(session.timer);
    googleStep.hidden = true;
    note(googleStatus, session.local ? 'Собираю локальные данные…' : 'Проверяю аккаунты Google…');
    try {
      const report = await invoke('google_check_run', { sessionId: session.id });
      if (!session.isCurrent()) return;
      if (session.local) {
        report.local_only = true;
        report.note ||= session.note;
      }
      renderGoogleReport(report, session.isCurrent);
    } catch (error) {
      if (session.isCurrent()) note(googleStatus, googleCheckError(error), 'error');
    } finally {
      if (googleSession === session) {
        endStep();
        if (!view.hidden) googleCheck.focus({ preventScroll: true });
      }
    }
  };

  redeemBtn.onclick = async () => {
    busy(redeemBtn, true);
    try {
      await invoke('open_redeem_chat');
    } catch {
      const target = pane === 'orders' ? $('shopOrdersStatus') : summary;
      note(target, 'Не удалось открыть Telegram. Активируй ключ в боте командой /redeem.', 'error');
    } finally {
      busy(redeemBtn, false);
    }
  };

  // Gateway checks have a separate lifetime from parser results and installed-app scans.
  let gatewayScan = 0;
  let gatewayProfile = isWindows ? profileId() : null;
  let gatewayTimer;
  document.addEventListener('cockpit:gateway-start', () => {
    ++gatewayScan;
    clearTimeout(gatewayTimer);
    codexLaunch.disabled = googleLaunch.disabled = codexEffort.disabled = true;
    note(cliStatus);
  });
  document.addEventListener('cockpit:gateway-end', e => {
    codexLaunch.disabled = googleLaunch.disabled = codexEffort.disabled = false;
    refreshGateway(e.detail.snapshot);
  });
  async function refreshGateway(snapshot) {
    clearTimeout(gatewayTimer);
    const request = ++gatewayScan;
    const id = isWindows ? profileId() : null;
    if (gatewayProfile !== id) {
      gatewayProfile = id;
      note(cliStatus);
      note(gatewayStatus, 'Проверяем шлюз…');
    }
    gatewayBar.hidden = !id || view.hidden || Boolean($('cockpitCard')?.open);
    if (gatewayBar.hidden || document.hidden || codexLaunch.disabled) return;
    try {
      const s = snapshot === undefined ? await gateway.status(id) : snapshot;
      if (request !== gatewayScan) return;
      if (!s) return note(gatewayStatus, 'Не удалось проверить шлюз. Проверь Cockpit Tools.', 'error');
      const rawError = typeof s.error === 'string' ? s.error.trim() : '';
      const ready = s.running && s.profile_matches && s.native_ready;
      const idleAutoErr = rawError.startsWith('Автопереключение.') && !ready;
      const error = s.install_error || (idleAutoErr ? '' : rawError);
      const summary = error
        ? [window.cockpitGateway.modelInfo(s), error].filter(Boolean).join(' · ')
        : ready
          ? ['Готово · через прокси профиля', window.cockpitGateway.modelInfo(s)].filter(Boolean).join(' · ')
          : s.running && !s.profile_matches ? 'Cockpit открыт вне выбранного профиля'
          : ['Cockpit запустится сам при открытии CLI', window.cockpitGateway.modelInfo(s)].filter(Boolean).join(' · ');
      const providerNote = !error && !s.error && s.provider_note;
      note(gatewayStatus, providerNote || summary, error ? 'error' : (ready && !providerNote ? 'ok' : ''));
    } catch {
      if (request === gatewayScan) note(gatewayStatus, 'Не удалось проверить шлюз. Проверь Cockpit Tools.', 'error');
    } finally {
      if (request === gatewayScan) gatewayTimer = setTimeout(refreshGateway, 30000);
    }
  }

  async function launchCli(platform) {
    const id = profileId();
    if (window.cockpitGateway.busy || codexLaunch.disabled || gatewayBar.hidden || !isWindows || !id || id !== gatewayProfile) return;
    const button = platform === 'codex' ? codexLaunch : googleLaunch;
    button.setAttribute('aria-busy', 'true');
    try {
      await gateway.launchFromPanel(platform, id, codexEffort, (text, state) => note(cliStatus, text, state));
    } finally {
      button.removeAttribute('aria-busy');
    }
  }
  codexLaunch.onclick = () => launchCli('codex');
  googleLaunch.onclick = () => launchCli('google');
  $('cockpitCard')?.addEventListener?.('toggle', () => refreshGateway());
  document.addEventListener('visibilitychange', () => refreshGateway());

  // Show Cockpit Tools launcher only when installed; never clutter users who don't have it.
  let scan = 0;
  let launching = false;
  let selectedProfile = null;
  async function scanCockpit(reload = false) {
    const request = ++scan;
    if (selectedProfile !== profileId()) {
      note(cockpitStatus);
      cockpitBox.hidden = true;
    }
    selectedProfile = profileId();
    cockpit.disabled = true;
    cockpitRetry.hidden = true;
    if (launching) return;
    if (!selectedProfile) {
      cockpit.hidden = true;
      cockpitBox.hidden = true;
      note(cockpitStatus);
      return;
    }
    try {
      let tool;
      if (isMac) {
        tool = (await invoke('claude_envs')).find(t => t.id === 'app-cockpit');
      } else {
        const programs = window.connectPrograms;
        await (reload ? programs.reload() : programs.ensure());
        if (!$('connectFailure').hidden) throw new Error();
        tool = programs.tool('cockpit');
      }
      if (request !== scan) return;
      if (isMac ? tool : tool?.path) {
        cockpit.hidden = false;
        cockpit.disabled = false;
        const proxied = !isMac && tool.running && tool.via_antidex && tool.via_antidex === selectedProfile;
        cockpitBox.hidden = !proxied;
        note(
          cockpitStatus,
          proxied ? 'Cockpit Tools работает через прокси профиля.' : '',
          proxied ? 'ok' : '',
        );
        return true;
      } else {
        cockpit.hidden = true;
        cockpitBox.hidden = true;
        note(cockpitStatus);
        return false;
      }
    } catch {
      if (request !== scan) return;
      cockpit.hidden = true;
      if (reload) {
        // Keep the error and Retry button visible after an explicit rescan fails (#476).
        cockpitBox.hidden = false;
        cockpitRetry.hidden = false;
        note(cockpitStatus, 'Не удалось найти Cockpit Tools. Проверь установку программы и повтори попытку.', 'error');
      } else {
        cockpitBox.hidden = true;
        note(cockpitStatus);
      }
      return false;
    } finally {
      if (request === scan) cockpit.removeAttribute('aria-busy');
    }
  }

  cockpitRetry.onclick = () => scanCockpit(true);
  cockpit.onclick = () => launchCockpit();
  async function launchCockpit(report) {
    const id = profileId();
    if (launching || !id || id !== selectedProfile) return scanCockpit();
    const request = ++scan;
    launching = true;
    busy(cockpit, true);
    cockpitRetry.hidden = true;
    cockpitBox.hidden = false;
    // The Google report can outlive the launcher scan when switching tabs.
    const show = (message, state) => {
      if (request === scan) note(cockpitStatus, message, state);
      report?.(message, state);
    };
    show('Запускаем Cockpit Tools…');
    try {
      if (isMac) {
        await invoke('claude_open', { id, env: 'app-cockpit', folder: null });
        show('Запрос на запуск Cockpit Tools отправлен.', 'ok');
      } else {
        const result = await gateway.ensureCockpit(id, 'manual', show);
        if (!result.cancelled) {
          show('Cockpit Tools запущен с прокси профиля.', 'ok');
          if (request === scan) refreshGateway();
        } else show('Запуск отменён.');
      }
    } catch (error) {
      const fallback = 'Не удалось запустить Cockpit Tools. Проверь прокси и установку программы.';
      show(errorMessage(error, fallback), 'error');
      if (request === scan) cockpitRetry.hidden = false;
    } finally {
      launching = false;
      if (request === scan && id === profileId()) busy(cockpit, false);
      else if (!view.hidden) scanCockpit();
    }
  }

  function invalidate() {
    clearTimeout(clock);
    clock = tick = null;
    // Rows are rebuilt after a tab switch. Keep the draft only on the active operation.
    for (const [key, row] of loginRows) {
      if (activeLogin?.key === key && activeLogin.sessionId === null) activeLogin.draft = row.oauthInput.value;
      row.oauthInput.value = '';
    }
    loginRows.clear();
    renderLogins();
    return ++revision;
  }

  const rubles = new Intl.NumberFormat('ru-RU', { style: 'currency', currency: 'RUB', maximumFractionDigits: 0 });
  const orderStates = {
    PENDING: 'Ожидает оплаты', PAID: 'Оплачено, готовим заказ', FULFILLED: 'Заказ выдан',
    FAILED: 'Не удалось выдать заказ. Обратись в поддержку.', CANCELED: 'Отменён',
    DISPUTED: 'Платёж оспорен', CHARGEBACKED: 'Платёж возвращён', PARTIALLY_REFUNDED: 'Частичный возврат',
  };

  // The tab probe and the history pane can overlap. Share only the current account's in-flight read.
  function fetchOrders() {
    if (!ordersRequest) {
      const request = Promise.resolve(invoke('shop_orders')).finally(() => {
        if (ordersRequest === request) ordersRequest = null;
      });
      ordersRequest = request;
    }
    return ordersRequest;
  }

  async function probeOrdersTab() {
    if (!acct.logged_in) {
      tabsBar.hidden = true;
      return;
    }
    const request = ordersRevision;
    try {
      const data = await fetchOrders();
      if (request !== ordersRevision || !acct.logged_in) return;
      if (Array.isArray(data?.orders)) {
        tabsBar.hidden = data.orders.length === 0;
      }
    } catch { /* Keep the last confirmed visibility. */ }
  }

  async function loadOrders() {
    if (!acct.logged_in) return switchPane('parser');
    const request = ++ordersRevision;
    const status = $('shopOrdersStatus');
    const list = $('shopOrdersList');
    const refresh = $('shopOrdersRefresh');
    list.replaceChildren();
    busy(refresh, true);
    list.setAttribute('aria-busy', 'true');
    note(status, 'Загружаем историю…');
    try {
      const data = await fetchOrders();
      if (request !== ordersRevision) return;
      note(status);
      renderOrders(data.orders, list, status);
    } catch {
      if (request !== ordersRevision) return;
      list.replaceChildren();
      note(status, acct.logged_in
        ? 'Не удалось загрузить историю. Обнови список.'
        : 'Войди в Antidex, чтобы увидеть историю заказов.', 'error');
    } finally {
      if (request === ordersRevision) {
        busy(refresh, false);
        list.removeAttribute('aria-busy');
      }
    }
  }

  function renderOrders(orders, list, status) {
    if (!Array.isArray(orders)) throw new Error();
    if (!orders.length) {
      tabsBar.hidden = true;
      if (pane === 'orders') switchPane('parser');
      return;
    }
    note(status, `Заказов в списке · ${orders.length}`);
    for (const order of orders) {
      const state = Object.hasOwn(orderStates, order.status) ? orderStates[order.status] : 'Уточняем статус';
      const r = row(order.title, `${rubles.format(order.price_rub)} · ${state}`, 'shop-order');
      if (order.status === 'FAILED') r.sub.dataset.state = 'error';
      if (order.status === 'FULFILLED' && order.delivery_text) {
        r.actions.append(button('2FA и CDK', () => {
          discardLogins();
          switchPane('parser', true, order.delivery_text);
        }, 'primary', 'key-round'), button('Копировать', () => copyText(order.delivery_text, r.status, 'Данные заказа скопированы.'), '', 'copy'));
      } else if (order.status === 'PENDING' && order.url) {
        const pay = linkButton('Оплатить', webUrl(order.url), r.status, 'primary');
        if (pay.disabled) note(r.status, 'Ссылка недоступна. Обнови список.', 'error');
        r.actions.append(pay);
      }
      list.append(r.item);
    }
    tabsBar.hidden = false;
    if (pane !== 'orders' && ordersRevision !== cancelledOrdersSwitch) showPane('orders');
  }

  // Rust returns whole seconds to the next 30-second boundary. Count against wall time
  // so a delayed IPC response, throttled webview or sleeping computer cannot extend a code.
  const seconds = () => Math.floor(Date.now() / 1000);
  let tick = null;
  function setCode(entry, code, remaining, issued) {
    if (!/^\d{6}$/.test(code) || !Number.isInteger(remaining) || remaining < 1 || remaining > 30) return false;
    entry.code = code;
    entry.issued = issued;
    entry.until = Math.min(issued + remaining, issued + 30 - issued % 30);
    return true;
  }

  async function renew(entry) {
    const request = revision;
    const issued = seconds();
    entry.pending = true;
    entry.code = '';
    entry.failed = false;
    drawCode(entry);
    try {
      const fresh = await invoke('shop_totp_code', { secret: entry.secret });
      if (request !== revision) return;
      entry.failed = !setCode(entry, fresh.code, fresh.remaining, issued);
    } catch {
      entry.failed = true;
    } finally {
      if (request === revision) {
        entry.pending = false;
        drawCode(entry);
      }
    }
  }

  function remaining(entry) {
    const now = seconds();
    return entry.code && now >= entry.issued ? Math.max(0, entry.until - now) : 0;
  }

  function drawCode(entry) {
    const { control, digits, time, glyph, failed, pending } = entry;
    const left = remaining(entry);
    if (!left && !failed && !pending && !document.hidden) return renew(entry);
    const label = left ? entry.code.slice(0, 3) + ' ' + entry.code.slice(3) : failed ? 'Повторить' : 'Обновляем…';
    if (digits.textContent !== label) {
      digits.textContent = label;
      control.setAttribute('aria-label', failed ? 'Повторить обновление кода 2FA' : 'Скопировать код 2FA');
      if (entry.status.textContent === 'Код 2FA скопирован.') note(entry.status);
      glyph.setAttribute('href', failed ? '#i-refresh-cw' : '#i-copy');
      busy(control, pending || (!left && !failed));
    }
    time.textContent = left ? `${left} с` : '';
    control.classList.toggle('expiring', left > 0 && left <= 5);
    control.style.setProperty('--remaining', `${left / 30 * 100}%`);
  }

  function codeButton(acc, status, issued, entries) {
    const control = button('', () => {
      if (entry.pending) return;
      if (!remaining(entry)) return renew(entry);
      copyText(entry.code, status, 'Код 2FA скопирован.');
    }, 'shop-totp');
    const digits = node('span', 'shop-digits');
    digits.id = `shopCode${entries.length}`;
    control.setAttribute('aria-describedby', digits.id);
    const time = node('span', 'shop-time');
    time.setAttribute('role', 'timer');
    const glyph = icon('copy');
    control.append('2FA', digits, time, glyph);
    const entry = { control, digits, time, glyph: glyph.firstChild, status, secret: acc.totp_secret };
    setCode(entry, acc.totp_code, acc.totp_remaining, issued);
    entries.push(entry);
    return control;
  }

  function startClock(entries) {
    if (!entries.length) return;
    tick = () => {
      clearTimeout(clock);
      if (document.hidden || view.hidden || pane !== 'parser') return;
      entries.forEach(drawCode);
      clock = setTimeout(tick, 1000 - Date.now() % 1000);
    };
    tick();
  }

  document.addEventListener('visibilitychange', () => tick?.());

  function accountRow(acc, index, issued, entries) {
    const r = row(acc.email, acc.source, 'shop-account');
    const copy = (label, text, message) => {
      const b = button(label, () => copyText(text, r.status, message), '', 'copy');
      b.setAttribute('aria-label', `Скопировать ${label.toLowerCase()}`);
      return b;
    };
    const key = emailKey(acc.email);
    const status = node('div', 'shop-note shop-login-status');
    status.id = `shopLoginStatus${index}`;
    status.setAttribute('role', 'status');
    status.setAttribute('aria-atomic', 'true');
    const loginBtn = button('В Cockpit', () => {
      if (loginRows.get(key)?.btn === loginBtn) return beginLogin(acc, key);
    }, 'primary', 'play');
    loginBtn.hidden = !isWindows;
    loginBtn.setAttribute('aria-describedby', status.id);
    const cancelBtn = button('Отмена', () => {
      if (activeLogin?.key === key && loginRows.get(key)?.cancelBtn === cancelBtn) return cancelLogin(activeLogin);
    }, 'ghost danger');
    const focusBtn = button('Показать окно', async b => {
      if (b.hidden || b.disabled || loginRows.get(key)?.focusBtn !== b) return;
      const owner = activeLogin?.key === key ? activeLogin : loginResults.get(key);
      busy(b, true);
      if (await gateway.focus() && owner) owner.showFocus = false;
      busy(b, false);
      renderLogins();
    }, 'ghost');
    focusBtn.hidden = true;
    cancelBtn.setAttribute('aria-describedby', status.id);
    const oauthBox = node('div', 'shop-oauth-bar');
    const label = node('label', '', 'Ссылка авторизации OAuth');
    const hint = node('div', 'shop-note', 'Нажми «Добавить аккаунт» в Cockpit Tools. Antidex подхватит новую ссылку. Её также можно вставить вручную.');
    hint.id = `shopOAuthHint${index}`;
    const oauthInput = node('input', 'mono');
    oauthInput.id = `shopOAuth${index}`;
    label.htmlFor = oauthInput.id;
    oauthInput.setAttribute('aria-describedby', hint.id);
    oauthInput.type = 'url';
    oauthInput.placeholder = 'https://…';
    oauthInput.autocomplete = 'off';
    oauthInput.spellcheck = false;
    const oauthGo = button('Запустить', () => {
      const login = activeLogin;
      if (login?.key !== key || loginRows.get(key)?.oauthInput !== oauthInput || !currentLogin(login, 'polling', 'manual')) return;
      const url = oauthInput.value.trim();
      if (!webUrl(url)) return loginNote(login, 'Вставь ссылку из Cockpit Tools, которая начинается с https://.', 'error');
      return launchLogin(login, url, null);
    }, 'primary', 'play');
    oauthInput.onkeydown = e => {
      if (e.key === 'Enter' && !e.isComposing) {
        e.preventDefault();
        oauthGo.click();
      }
    };
    oauthBox.append(label, hint, oauthInput, oauthGo);

    r.actions.append(
      loginBtn,
      cancelBtn,
      focusBtn,
      copy('Логин', acc.email, 'Логин скопирован.'),
      copy('Пароль', acc.password, 'Пароль скопирован.'),
    );
    const mail = webUrl(acc.mail_url);
    if (mail) {
      r.sub.textContent = [acc.source, 'Почта на ' + mail.hostname].filter(Boolean).join(' · ');
      r.actions.append(linkButton('Почта', mail, r.status));
    }
    const security = linkButton('Сменить данные', securityUrl, r.status);
    security.title = 'Открыть настройки безопасности ChatGPT в браузере Antidex для смены пароля или 2FA';
    r.actions.append(security);
    if (acc.totp_secret) r.status.before(codeButton(acc, r.status, issued, entries));
    const cockpitBadge = node('span', 'shop-badge');
    cockpitBadge.hidden = true;
    r.status.before(cockpitBadge, status, oauthBox);
    loginRows.set(key, { item: r.item, index, btn: loginBtn, cancelBtn, focusBtn, status, oauthBox, oauthInput, oauthGo, cockpitBadge });
    return r.item;
  }

  function cdkSteps(key) {
    const steps = Array.isArray(key.steps) ? key.steps.filter(s => typeof s === 'string' && s.trim()) : [];
    if (steps.length) return steps;
    // Older parsers return numbered GEM instructions or arrow-separated CK instructions.
    return (key.instructions || '').split(/(?:^|\s+)\d+[.)]\s+|→|\r?\n/).map(s => s.trim()).filter(Boolean);
  }

  function keyRow(key, index) {
    const subtitle = ['CDK', key.service || 'ИИ-сервис', key.shop].filter(Boolean).join(' · ');
    const r = row(key.code, subtitle, 'shop-key');
    r.sub.id = `shopKeyService${index}`;
    r.item.setAttribute('role', 'group');
    r.item.setAttribute('aria-labelledby', r.sub.id);
    r.status.id = `shopKeyStatus${index}`;
    const url = webUrl(key.activate_url);
    const copy = button('Копировать', () => copyText(key.code, r.status, 'Ключ скопирован.'), '', 'copy');
    const activate = button('Активировать', async () => {
      if (!url || activate.disabled) return;
      const id = profileId();
      if (!id) return note(r.status, 'Сначала настрой подключение в разделе «Прокси».', 'error');
      const request = revision;
      busy(activate, true);
      copy.disabled = true;
      note(r.status, 'Копируем ключ…');
      const copied = await writeClipboard(key.code);
      try {
        if (request !== revision || id !== profileId()) return;
        const opening = `открываем ${url.hostname} в браузере Antidex…`;
        note(r.status, copied ? 'Ключ скопирован — ' + opening : 'Ключ не скопирован — ' + opening);
        await invoke('open_link', { id, url: url.href });
        if (request === revision) note(r.status, copied
          ? 'Ключ в буфере обмена, сайт открыт в браузере Antidex.'
          : 'Сайт открыт в браузере Antidex. Нет доступа к буферу обмена, скопируй ключ вручную.', copied ? 'ok' : 'error');
      } catch {
        if (request === revision) note(r.status,
          (copied ? 'Ключ в буфере обмена. ' : 'Ключ не скопирован. ') + linkError(), 'error');
      } finally {
        if (request === revision && id !== profileId()) note(r.status, 'Профиль изменился. Повтори активацию.', 'error');
        busy(activate, false);
        copy.disabled = false;
      }
    }, 'primary');
    activate.append(icon('external-link'));
    activate.disabled = !url;
    activate.setAttribute('aria-describedby', r.status.id);
    if (url) activate.title = `Скопировать ключ и открыть ${url.hostname} в браузере Antidex`;
    else note(r.status, 'Ссылка для активации недоступна.', 'error');
    r.actions.append(activate, copy);

    const help = node('div', 'shop-instructions');
    const heading = node('div', 'shop-key-heading');
    const done = button('Активировано', () => {
      if (activatedCdks.has(key.code)) activatedCdks.delete(key.code);
      else activatedCdks.add(key.code);
      renderDone();
    }, 'shop-key-done', 'check');
    function renderDone() {
      const active = activatedCdks.has(key.code);
      done.setAttribute('aria-pressed', String(active));
      done.title = active ? 'Снять отметку об активации' : 'Отметить ключ как активированный';
      r.item.classList.toggle('is-activated', active);
    }
    renderDone();
    const site = node('strong', '', url ? url.hostname : 'Активация CDK');
    if (url) site.prepend(node('span', '', 'Активация на '));
    heading.append(site, done);
    help.append(heading);
    const checked = checkedCdkSteps.get(key.code) || new Set();
    for (const [i, step] of cdkSteps(key).entries()) {
      const label = node('label');
      const check = node('input');
      check.type = 'checkbox';
      check.checked = checked.has(i);
      check.onchange = () => {
        if (check.checked) checked.add(i);
        else checked.delete(i);
        if (checked.size) checkedCdkSteps.set(key.code, checked);
        else checkedCdkSteps.delete(key.code);
      };
      label.append(check, node('span', '', step));
      help.append(label);
    }
    r.item.append(help);
    return r.item;
  }

  function renderDrop(drop, issued) {
    const entries = [];
    const counts = [];
    if (drop.accounts.length) counts.push(`Аккаунтов · ${drop.accounts.length}`);
    if (drop.cdk_keys.length) counts.push(`CDK-ключей · ${drop.cdk_keys.length}`);
    if (!counts.length) {
      note(summary, 'Ничего не распознано. Проверь логин, пароль или формат ключа GEM-… или CK-… и вставь данные заново.', 'error');
      return;
    }
    const rows = document.createDocumentFragment();
    for (const [i, acc] of drop.accounts.entries()) rows.append(accountRow(acc, i + 1, issued, entries));
    for (const [i, key] of drop.cdk_keys.entries()) rows.append(keyRow(key, i + 1));
    renderLogins();
    refreshCockpitCodex();
    results.append(rows);
    note(summary, counts.join('   /   '));
    // Rebuild rows from the parsed result on return, without retaining the original message.
    parsed = { drop, issued };
    const moveFocus = document.activeElement === input || document.activeElement === $('shopParse');
    input.value = '';
    showEntry(false);
    if (moveFocus) $('shopEdit').focus({ preventScroll: true });
    startClock(entries);
  }

  function showEntry(editing) {
    $('shopEntry').hidden = $('shopParse').hidden = !editing;
    $('shopEdit').hidden = editing;
    $('shopParse').disabled = !input.value.trim();
    $('shopClear').disabled = !input.value && !parsed;
    $('shopChoose').disabled = false;
    results.removeAttribute('aria-busy');
  }

  function resetParser() {
    const request = invalidate();
    parsed = null;
    results.replaceChildren();
    note(summary, 'Данные обрабатываются локально на этом устройстве.');
    showEntry(true);
    return request;
  }

  async function parseNow(text = input.value) {
    input.value = '';
    const request = resetParser();
    if (!text.trim()) return;
    const issued = seconds();
    $('shopParse').disabled = true;
    $('shopClear').disabled = false;
    results.setAttribute('aria-busy', 'true');
    note(summary, 'Распознаём данные…');
    try {
      const drop = await invoke('parse_shop_drop', { text });
      if (request === revision) renderDrop(drop, issued);
    } catch {
      if (request !== revision) return;
      results.replaceChildren();
      note(summary, 'Не удалось распознать данные. Вставь их заново или выбери файл.', 'error');
    } finally {
      if (request === revision) {
        $('shopParse').disabled = !input.value.trim();
        $('shopClear').disabled = !input.value && !parsed;
        results.removeAttribute('aria-busy');
      }
    }
  }

  async function readFiles(files) {
    if (!files.length || view.hidden || pane !== 'parser') return;
    discardLogins();
    const request = resetParser();
    $('shopChoose').disabled = $('shopParse').disabled = true;
    $('shopClear').disabled = false;
    note(summary, 'Читаем файлы…');
    try {
      const chunks = await Promise.all(files.map(f => f.text()));
      if (request !== revision) return;
      if (!chunks.some(chunk => chunk.trim()) || chunks.some(chunk => chunk.includes('\0'))) throw new Error();
      parseNow([input.value, ...chunks].filter(Boolean).join('\n'));
    } catch {
      if (request !== revision) return;
      showEntry(true);
      note(summary, 'Не удалось прочитать данные. Выбери непустой текстовый файл.', 'error');
    }
  }

  $('shopChoose').onclick = () => $('shopFile').click();
  $('shopFile').onchange = e => {
    readFiles([...e.target.files]);
    e.target.value = '';
  };
  input.ondragover = e => { if (e.dataTransfer.types.includes('Files')) e.preventDefault(); };
  input.ondrop = e => {
    if (!e.dataTransfer.files.length) return;
    e.preventDefault();
    readFiles([...e.dataTransfer.files]);
  };
  input.oninput = e => {
    discardLogins();
    if (e.inputType === 'insertFromPaste' || e.inputType === 'insertFromDrop') parseNow();
    else resetParser();
  };
  input.onkeydown = e => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !e.isComposing && !$('shopParse').disabled) {
      e.preventDefault();
      parseNow();
    }
  };
  $('shopParse').onclick = () => parseNow();
  $('shopEdit').onclick = () => {
    resetParser();
    note(summary, 'Вставь изменённые данные или выбери файл заново.');
    input.focus();
  };
  $('shopClear').onclick = () => {
    discardLogins();
    input.value = '';
    resetParser();
    input.focus();
  };

  function showPane(next, focus = false) {
    invalidate();
    results.replaceChildren();
    pane = next;
    for (const name of tabs) {
      const tab = $('shopTab_' + name);
      const selected = name === pane;
      $('shopPane_' + name).hidden = !selected;
      tab.classList.toggle('on', selected);
      tab.setAttribute('aria-selected', String(selected));
      tab.tabIndex = selected ? 0 : -1;
    }
    view.scrollTop = 0;
    if (focus && !tabsBar.hidden) $('shopTab_' + pane).focus({ preventScroll: true });
  }

  function switchPane(next, focus = false, delivery) {
    ++ordersRevision;
    $('shopOrdersList').replaceChildren();
    showPane(next === 'orders' && acct.logged_in && !tabsBar.hidden ? 'orders' : 'parser', focus);
    if (pane === 'orders') return loadOrders();
    busy($('shopOrdersRefresh'), false);
    $('shopOrdersList').removeAttribute('aria-busy');
    if (delivery !== undefined) parseNow(delivery);
    else if (parsed) renderDrop(parsed.drop, parsed.issued);
    else resetParser();
  }

  function openPane(next = pane) {
    if (next === 'orders' && acct.logged_in && tabsBar.hidden) {
      // Keep the parser visible until the requested history is confirmed.
      if (pane !== 'parser') switchPane('parser');
      return loadOrders();
    }
    switchPane(next);
    if (pane === 'parser') probeOrdersTab();
  }

  for (const [i, name] of tabs.entries()) {
    const tab = $('shopTab_' + name);
    tab.onclick = () => { if (pane !== name) switchPane(name); };
    tab.onkeydown = event => {
      if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing) return;
      const index = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[event.key];
      if (index == null) return;
      event.preventDefault();
      const next = tabs[(index + tabs.length) % tabs.length];
      if (next !== pane) switchPane(next, true);
    };
  }
  $('shopOrdersRefresh').onclick = loadOrders;

  function accountKey() {
    return acct.logged_in ? acct.me?.tg_id ?? true : null;
  }
  document.addEventListener('app:account-changed', () => {
    refreshGateway();
    const next = accountKey();
    if (next !== account || googleProfile !== profileId()) resetGoogle();
    if (next === account) return;
    ++ordersRevision;
    ordersRequest = null;
    discardLogins();
    activatedCdks.clear();
    checkedCdkSteps.clear();
    pane = 'parser';
    input.value = '';
    resetParser();
    $('shopOrdersList').replaceChildren();
    tabsBar.hidden = true;
    account = next;
    if (!view.hidden) openPane();
  });
  document.addEventListener('app:profile-changed', () => {
    refreshGateway();
    renderLogins();
    if (googleProfile !== profileId()) resetGoogle();
    if (activeLogin && activeLogin.id !== profileId()) cancelLogin(activeLogin);
    if (!view.hidden && profileId() !== selectedProfile) scanCockpit();
  });
  document.addEventListener('app:tab-changed', e => {
    refreshGateway();
    if (e.detail === 'shop') {
      scanCockpit();
      openPane();
    } else {
      ++scan;
      ++ordersRevision;
      invalidate();
      results.replaceChildren();
      $('shopOrdersList').replaceChildren();
    }
  });

  window.shopAccounts = {
    open(target = 'parser') {
      const resolved = tabs.includes(target) ? target : 'parser';
      if (view.hidden) {
        pane = resolved;
        showTab('shop');
      } else if (resolved !== pane) {
        if (resolved === 'orders') openPane('orders');
        else switchPane('parser');
      } else if (resolved === 'parser') {
        // Keep the pending read for tab visibility without leaving the current drop.
        cancelledOrdersSwitch = ordersRevision;
      }
    },
  };
})();
