// macOS home: a compact VPN-style screen. The country on top, one switch for Claude in the middle (on: the exit
// checked, the protection set up, Claude Code installed; off: Claude goes nowhere), where to work with it at the
// bottom: the Antidex browser on its own card (the main place), then Terminal and what is found on this Mac. The switch's colour and the country row come
// from the home card (home.js), which this layout hides. The protection follows the profile (`claude_route_sync`)
// and is set up by itself on the first start; «Настройки → Дополнительно → Защита Claude» removes it.
(() => {
  // The switch is the Claude protection (route, guard, hook, hosts, PATH) on macOS and on Windows. The places are found
  // on the Mac; on Windows they are the programs the Windows scan found, started through the relay.
  const win = !isMac;
  document.documentElement.dataset.go = win ? 'windows' : 'macos';
  const view = $('view-profile'), power = $('mhPower'), dial = $('mhDial'), envs = $('mhEnvs');
  {
    const page = document.createElement('div');
    page.className = 'mac-home mh-programs';
    page.dataset.page = 'all';
    page.id = 'mhPrograms';
    page.append(document.querySelector('#macHome .mh-work'));
    $('view-connect').prepend(page);
    // «Проверка» lives on the «Прокси» page now (the owner): its details and, in the team's build, the diagnostics go
    // under the proxy check card; the tab leaves the sidebar and opening it lands on the home
    const checks = document.createElement('div');
    checks.className = 'mh-check-full';
    checks.id = 'mhCheckFull';
    checks.append(...document.querySelectorAll('#view-check #checkCard, #view-check .settings-group'));
    $('mhProxy').after(checks);
    TAB_ALIASES.set('check', 'profile');
    const top = () => { $('mhMain').scrollTop = 0; };
    requestAnimationFrame(top);
    document.addEventListener('app:tab-changed', event => { if (event.detail === 'profile') requestAnimationFrame(top); });
  }
  const FOLDER_KEY = 'go.folder';
  let folder = localStorage.getItem(FOLDER_KEY) || '';
  let installed = false, off = false, removed = false, busy = false, busyLabel = 'Включаю…', autoTried = false, trayPower = '';
  listen('tray:power', () => { if (!dial.disabled) dial.click(); }).catch(() => {});
  let synced = { id: '', ip: '' };   // what the route was last written for
  let syncSeq = 0, syncFailed = false;
  let note = { text: '', kind: '' };  // the line under the switch: progress, a result or an error
  let noteTimer = 0;
  const checksByProfile = new Map();   // profile id -> { checks, passed, failed, report, error, at }
  let checksRequest = null;   // «Проверка защиты» (below)
  const currentChecks = () => (current ? checksByProfile.get(current.id) || null : null);

  view.classList.add('mac-go');
  $('macHome').hidden = false;

  const ready = () => !!current && !gateNeeded();
  const isOn = () => installed && !off;
  let selectedProfile = current?.id, profileEpoch = 0;
  function profileOperation() {
    const id = current.id, epoch = profileEpoch;
    return { id, valid: () => epoch === profileEpoch && current?.id === id && ready() };
  }

  // a result fades after a while; progress and errors stay until the next action
  function hint(text, kind = '') {
    clearTimeout(noteTimer);
    note = { text, kind };
    const page = $('mhPageHint');
    if (page) { page.textContent = text; page.hidden = !text; if (kind) page.dataset.kind = kind; else delete page.dataset.kind; }
    if (text && kind === 'ok') noteTimer = setTimeout(() => hint(''), 12000);
    render();
  }

  function render() {
    const card = $('homeCard').dataset.state || 'off';   // ok | ready | wait | warn | off, from home.js
    const checks = currentChecks();
    const doubt = isOn() && ready() && card !== 'off' && card !== 'warn' && card !== 'wait' && (checks?.failed > 0 || !!checks?.error || syncFailed);   // «Проверка защиты» or route sync found a problem
    const state = busy ? 'busy'
      : !isOn() || !ready() || card === 'off' ? 'off'
      : card === 'warn' || doubt ? 'warn'
      : card === 'wait' ? 'busy'
      : 'on';
    power.dataset.state = state;
    // A reachable proxy alone doesn't confirm isolation. Only the verified verdict lights the route.
    $('mhProxy').dataset.route = state === 'on' ? (card === 'ok' ? 'protected' : 'ready')
      : state === 'warn' ? 'warning' : state === 'busy' || card === 'wait' ? 'checking' : 'off';
    dial.disabled = busy || !ready();
    // the tray's «Выключить защиту» / «Включить защиту» (screen 13) says what the switch would do now
    const tray = `${isOn()}|${!dial.disabled}`;
    if (isWindows && tray !== trayPower) { trayPower = tray; invoke('tray_power', { on: isOn(), ready: !dial.disabled }).catch(() => {}); }
    dial.setAttribute('aria-pressed', String(isOn()));
    dial.setAttribute('aria-label', isOn() ? 'Выключить' : 'Включить');
    $('mhStateText').textContent = busy ? busyLabel
      : !isOn() ? 'Выключено'
      : !ready() || card === 'off' ? 'Прокси не подключён'
      : card === 'warn' ? $('homeTitle').textContent
      : card === 'wait' ? 'Проверяю…'
      : syncFailed ? 'Не удалось переключить защиту'
      : doubt ? 'Проверь защиту'
      : card === 'ok' ? 'Защищено'
      : profileChecks.get(current?.id)?.done ? 'Прокси подключён'
      : 'Проверка не выполнена';
    let { text, kind } = note;
    if (!text) {
      if (!ready()) text = $('homeSub').textContent;   // sign in, the subscription, a country
      else if (isOn() && card === 'warn') { text = $('homeSub').textContent; kind = 'err'; }
      else if (syncFailed) { text = 'Не удалось обновить маршрут защиты для этого профиля. Проверь прокси и повтори.'; kind = 'err'; }
      else if (doubt) {
        text = checks?.error && checks.failed === 0
          ? `Проверка защиты завершилась с ошибкой: ${checks.error} Нажми «Проверь защиту», чтобы повторить проверку.`
          : `Ошибок при проверке: ${checks.failed}. Нажми «Проверь защиту», чтобы узнать подробности.`;
        kind = 'err';
      }
      else if (isOn() && card === 'ready') text = 'Нажми «Проверить», чтобы подтвердить выход через прокси';
      else if (!isOn()) text = installed ? 'Включи защиту, чтобы Claude мог выйти в сеть' : 'Нажми кнопку, чтобы настроить прокси и Claude Code';
    }
    // the proxy does not answer (screen 12, variant 1 = D12a): what it means, retry, support
    $('mhDown').hidden = !(isOn() && card === 'warn') || busy;
    const line = $('mhHint');
    line.textContent = text;
    if (kind === 'err') line.dataset.kind = 'err'; else delete line.dataset.kind;
    // D12a: the box under the word says what it means; the server's own words stay on hover, not as a second red line
    const down = !$('mhDown').hidden;
    line.hidden = down && !note.text;
    const downNote = $('mhDown').querySelector('.mh-down-note');
    downNote.title = down ? $('homeSub').textContent : '';
    if (down) downNote.textContent = profileChecks.get(current?.id)?.error
      ? 'Браузер Antidex и Claude Code не выйдут в сеть напрямую.'
      : $('homeSub').textContent;
    for (const b of document.querySelectorAll('#mhEnvs .mh-row')) {
      // the cage, a program to install, Mac strict-only desktop apps (Antigravity/Claude/T3/OpenCode/OpenClaw),
      // and Mac sandboxed CLI agents run through the profile relay directly without needing the Claude hosts toggle
      const envId = b.dataset.env || '';
      const explains = envId === 'cage' || /^(install|web|get)-/.test(envId);
      const relayDirect = b.dataset.strictOnly === '1' || (!win && envId.startsWith('agent-'));
      if (b.getAttribute('aria-busy') !== 'true') {
        b.disabled = relayDirect ? (busy || !ready()) : (!explains && (busy || !isOn() || !ready()));
      }
      b.classList.toggle('mh-off', explains && (!ready() || (!isOn() && !/^(install|web|get)-/.test(envId))));
    }
    for (const p of document.querySelectorAll('#mhEnvs .mh-item:not(.has-strict) > .mh-strict')) {
      if (p.dataset.busy !== '1') {
        for (const c of p.querySelectorAll('.mh-chip')) c.disabled = busy || !ready();
      }
    }
    // the browser does not wait for the switch: it has its own proxy and fingerprint (home.js decides when it can open)
    $('mhBrowser').disabled = $('homeBrowser').disabled;
    $('mhBrowserSub').textContent = browserReady ? 'claude.ai · отпечаток профиля' : 'Ставится один раз';
    syncQuickAi(state);
    $('mhBrowserGo').textContent = browserReady ? 'Открыть' : 'Установить';
    if (filteredBrowserReady !== browserReady) filterPrograms();
    $('goSettings').hidden = !installed;
    country();
  }

  function country() {
    const flag = $('homeFlag'), mine = $('mhFlag');
    if (mine.innerHTML !== flag.innerHTML) { mine.dataset.flag = flag.dataset.flag; mine.innerHTML = flag.innerHTML; }
    const p = current, gate = gateNeeded();
    const code = !p || gate ? '' : p.mode === 'own' ? isoCountry(p.country) : subscriptionCountry(acct.me);
    const exit = p ? profileChecks.get(p.id)?.result?.exit : null;
    $('mhName').textContent = code ? countryName(code) || code : 'Прокси';
    // the exit address only in the team's build (exitLabel): a user's screenshot never shows the proxy's IP
    $('mhSub').textContent = gate || !p ? 'не подключён'
      : isAdmin() ? [exit?.ip || p.exit_ip, exit?.city].filter(Boolean).join(' · ') || (p.mode === 'own' ? 'свой прокси' : 'по подписке')
      : p.mode === 'own' ? (exit?.city || 'свой прокси') : 'выдано ботом';
    paintProxy(code, exit);
    // the profile rows below are only for the browser download; with the browser in place the screen is just this
    view.classList.toggle('go-browser-ok', browserReady);
    view.classList.toggle('mh-own', p?.mode === 'own');   // an own profile keeps its delete button
  }

  // ---------- the home's proxy check (the owner, VM run): the country and city, the answer time and when it was
  // checked, one «Проверить». The exit IP only in the team's build: a user's screen never shows the proxy's address.
  function ago(at) {
    const s = Math.max(0, Math.round((Date.now() - at) / 1000));
    return s < 10 ? 'только что' : s < 60 ? `${s} с назад` : s < 3600 ? `${Math.floor(s / 60)} мин назад` : `${Math.floor(s / 3600)} ч назад`;
  }
  function paintProxy(code, exit) {
    const p = current, check = p ? profileChecks.get(p.id) : null;
    const flag = $('mhpFlag');
    if (code && flag.dataset.flag !== code) setFlag(flag, code);
    else if (!code && flag.dataset.flag !== '') { flag.dataset.flag = ''; flag.innerHTML = uiIcon('shield'); }
    const connected = p && !gateNeeded();
    const location = connected ? [code ? countryName(code) || code : 'Прокси', exit?.city].filter(Boolean).join(' · ') : 'Нет прокси';
    textWithTitle($('mhpWhere'), location);
    const meta = $('mhpMeta');
    delete meta.dataset.kind;
    if (!connected) meta.textContent = 'Прокси не подключён';
    else if (check?.pending) meta.textContent = 'Проверяю выход…';
    else if (check?.error) { meta.textContent = check.error; meta.dataset.kind = 'err'; }
    else if (check?.at && check.result) {
      meta.textContent = [isAdmin() && exit?.ip ? `IP ${exit.ip}` : '', check.ms ? `Ответ за ${check.ms} мс` : 'Проверено', ago(check.at)].filter(Boolean).join(' · ');
    } else meta.textContent = 'Прокси ещё не проверен';
    $('mhpCheck').disabled = !connected || !!check?.pending;
  }
  $('mhpCheck').onclick = () => $('homeCheck').click();
  setInterval(() => { if (!document.hidden && document.body.classList.contains('on-home-go')) country(); }, 15000);

  // ---------- where to work with Claude Code, laid out like a VPN app's server list: a card per kind with its count
  // (Терминалы: the Mac's Terminal and the terminal apps found; IDE: VS Code and its forks, JetBrains, Xcode, Zed…; the
  // command line agents), each one folding, «Скрыть все» above. The cards scroll under the switch. A row: the app's icon, its name,
  // a line on Claude in it, a mark on the right (green: Claude Code is inside; amber: something to do). The last place
  // opened keeps a bar on its left.
  const GROUPS = [
    { id: 'bosses', title: 'Основные ИИ', kinds: ['boss'] },
    { id: 'ide', title: 'Другие программы', kinds: ['code', 'jetbrains', 'app'] },
    { id: 'autonomous', title: 'Автономные агенты', kinds: ['autonomous'] },
    { id: 'agent', title: 'Консольные агенты', kinds: ['agent'] },
    { id: 'term', title: 'Терминал', kinds: ['terminal'] },
  ];
  const BOSS_RANK = new Map([
    ['cage', 1],
    ['terminal', 2],
    ['claude-cli', 3], ['agent-claude', 3], ['install-claude', 3],
    ['claude', 4], ['code-claude', 4], ['app-claude', 4], ['install-claude-desktop', 4],
    ['codex', 5], ['agent-codex', 5], ['install-codex', 5],
    ['chatgpt', 6], ['code-chatgpt', 6], ['app-chatgpt', 6], ['get-chatgpt-desktop', 6], ['web-chatgpt', 6],
    ['antigravity', 7], ['code-antigravity', 7], ['install-antigravity', 7],
    ['agy', 8], ['agent-agy', 8], ['install-agy', 8],
  ]);
  function bossRank(id) {
    if (BOSS_RANK.has(id)) return BOSS_RANK.get(id);
    if (id.startsWith('code-claude')) return 4;
    if (id.startsWith('code-chatgpt')) return 6;
    if (id.startsWith('code-antigravity')) return 7;
    return 0;
  }
  const AUTONOMOUS_IDS = new Set([
    'opencode', 'opencode-cli', 'install-opencode-cli', 'agent-opencode', 'code-opencode',
    'hermes', 'install-hermes', 'agent-hermes',
    'openclaw', 'install-openclaw', 'agent-openclaw', 'code-openclaw',
  ]);
  // the Mac's own Terminal is always there: Claude Code starts in it strict
  const TERMINAL = { id: 'terminal', name: 'Терминал', kind: 'terminal', sub: 'Claude Code · сеть только через прокси', cls: 'term', icon: 'square-terminal' };
  // Windows: «Клетка для Claude» (cage.rs): Claude Code in its own Debian whose only way out is the relay
  let cage = { supported: false, wsl: false, exists: false, problem: null };
  const cageRow = () => ({ id: 'cage', name: 'Клетка для Claude', kind: 'terminal', cls: 'term', icon: 'shield',
    sub: cage.problem ? 'Не работает с этими настройками WSL' : !cage.wsl ? 'Нужен WSL 2'
      : cage.exists ? 'Отдельный Debian · выход только через прокси'
      : 'Отдельный Debian для Claude Code · создать' });
  // Freehand, for a test: an agent without a sandbox of its own, so only inside the cage
  const freehandRow = () => ({ id: 'freehand', name: 'Freehand', kind: 'terminal', cls: 'term', icon: 'terminal',
    sub: 'Для теста · только в клетке, первый запуск ставит его туда' });
  const FOLD_KEY = 'go.folded', LAST_KEY = 'go.last';
  let folded = new Set((() => { try { const v = JSON.parse(localStorage.getItem(FOLD_KEY) || '[]'); return Array.isArray(v) ? v : []; } catch { return []; } })());
  let last = localStorage.getItem(LAST_KEY) || '';
  let tools = [], scanned = false, lastScan = 0;
  const AGENT_INSTALLS = new Set(['agy', 'codex', 'hermes', 'openclaw', 'opencode-cli']);
  const INSTALLED_AS = {
    'install-claude-desktop': win ? 'claude' : 'code-claude',
    'install-antigravity': win ? 'antigravity' : 'code-antigravity',
    'install-agy': win ? 'agy' : 'agent-agy',
    'install-codex': win ? 'codex' : 'agent-codex',
    'install-hermes': win ? 'hermes' : 'agent-hermes',
    'install-openclaw': win ? 'openclaw' : 'agent-openclaw',
    'install-opencode-cli': win ? 'opencode-cli' : 'agent-opencode',
  };
  const tasks = new Map();   // env id -> { steps, step, label, text, done, total, state }
  const strictBusy = new Set();   // Firewall changes outlive the row and card that started them.
  const TASK_STEPS = { 'install-antigravity': ['download', 'verify', 'install', 'setup'], 'install-claude-desktop': ['download', 'verify', 'install', 'setup'],
    'install-agy': ['download', 'verify', 'install', 'setup'], 'install-codex': ['download', 'verify', 'install', 'setup'],
    'install-hermes': ['download', 'verify', 'install', 'setup'], 'install-openclaw': ['download', 'verify', 'install', 'setup'],
    'install-opencode-cli': ['download', 'verify', 'install', 'setup'],
    freehand: ['download', 'install', 'setup'],
    cage: ['download', 'create', 'install', 'network', 'check'] };

  const isAgDesktop = id => id === 'antigravity' || id.startsWith('code-antigravity') || id === 'install-antigravity';
  const isAgCli = id => id === 'agy' || id === 'agent-agy';
  const agInventory = list => list.map(t => t.id).filter(id => isAgDesktop(id) || isAgCli(id)).sort().join(',');
  const ag = window.connectPrograms.antigravity;

  function row(env) {
    const content = programRow(env);
    if (!isAgDesktop(env.id) && !isAgCli(env.id)) return content;
    const item = content.matches('.mh-item') ? content : document.createElement('div');
    if (item !== content) { item.className = 'mh-item'; item.append(content); }
    item.classList.add('ag-item');
    item.append(ag.panel(isAgCli(env.id)));
    return item;
  }
  function programRow(env) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'mh-row' + (env.id === last ? ' on' : '');
    button.dataset.env = env.id;
    button.dataset.kind = env.kind || '';
    button.title = env.sub || '';
    const app = document.createElement('span');
    app.className = 'mh-app ' + (env.cls || (env.img ? 'img' : 'letter'));
    const brand = !env.img && window.brandIcon?.(env.id);
    if (env.img) { const img = new Image(); img.src = env.img; img.alt = ''; app.append(img); }
    else if (brand) { app.className = 'mh-app brand'; app.innerHTML = brand.svg; app.style.background = brand.tile; }
    else if (env.icon) app.innerHTML = uiIcon(env.icon);
    else app.textContent = env.name[0];
    const text = document.createElement('span');
    text.className = 'mh-row-text';
    const name = document.createElement('b'), sub = document.createElement('span');
    name.textContent = env.name;
    sub.textContent = env.sub || '';
    text.append(name, sub);
    button.append(app, text);
    if (env.id.startsWith('install-')) {
      const pill = document.createElement('span');
      pill.className = 'mh-install-pill';
      pill.textContent = 'Установить';
      button.append(pill);
    } else if (env.id.startsWith('web-')) {
      const pill = document.createElement('span');
      pill.className = 'mh-install-pill ghost';
      pill.textContent = 'В браузере';
      button.append(pill);
    } else if (env.id.startsWith('get-')) {
      const pill = document.createElement('span');
      pill.className = 'mh-install-pill ghost';
      pill.textContent = 'В магазине';
      button.append(pill);
    }
    if (env.warn) button.insertAdjacentHTML('beforeend', uiIcon('triangle-alert', 'mh-mark warn'));
    else if (env.tag === 'Claude Code') button.insertAdjacentHTML('beforeend', uiIcon('check', 'mh-mark ok'));
    button.insertAdjacentHTML('beforeend', uiIcon('chevron-right', 'mh-go'));
    button.onclick = () => openEnv(env, button);
    if (tasks.has(env.id)) requestAnimationFrame(() => paintTask(env.id));
    // a Windows program: «…» at the row's end opens its card (strict mode, sign-in links, the shortcut, launch)
    if (win && (env.kind === 'app' || env.id === 'terminal') && env.shortcut) {
      const item = document.createElement('div');
      item.className = 'mh-item has-act';
      const act = document.createElement('button');
      act.type = 'button';
      act.className = 'mh-row-act';
      act.title = 'Строгий режим, ссылки входа, ярлык';
      act.setAttribute('aria-label', `Настройки программы · ${env.name}`);
      act.setAttribute('aria-haspopup', 'dialog');
      act.innerHTML = uiIcon('ellipsis');
      act.onclick = () => openProgramCard(env, button, act);
      item.append(button);
      // screen 05: «Строгий режим» right in the row, for a program the firewall can hold
      const tool = window.connectPrograms?.tool(env.id);
      if (tool?.can_strict) {
        item.classList.add('has-strict');
        sub.textContent = strictWord(tool);
        const sw = document.createElement('label');
        sw.className = 'mh-strict';
        sw.title = 'Брандмауэр Windows не пустит программу в интернет мимо прокси';
        sw.innerHTML = '<span class="mh-strict-label">Строгий режим</span><span class="pl-switch"><input type="checkbox" role="switch"><span></span></span>';
        const input = sw.querySelector('input');
        input.dataset.strictRow = env.id;
        input.setAttribute('aria-label', `Строгий режим · ${env.name}`);
        input.checked = tool.strict === 'on';
        input.disabled = input.indeterminate = strictBusy.has(env.id);
        input.onchange = () => setRowStrict(env, input);
        item.append(sw);
      }
      item.append(act);
      return item;
    }
    // a VS Code-family or Electron AI desktop program on the Mac gets its strict start and its Dock icon cleanly under the row
    if (!win && env.kind === 'code') {
      const item = document.createElement('div');
      item.className = 'mh-item';
      const panel = strictPanel(env, env.strict_only ? sub : null);
      if (env.strict_only) {
        button.dataset.strictOnly = '1';
        button.onclick = () => panel.__start();
      }
      item.append(button, panel);
      return item;
    }
    return button;
  }
  function card(group) {
    const box = document.createElement('section');
    box.className = 'mh-group';
    box.dataset.group = group.id;
    const open = !folded.has(group.id);
    const head = document.createElement('button');
    head.type = 'button';
    head.className = 'mh-group-head';
    head.setAttribute('aria-expanded', String(open));
    head.setAttribute('aria-controls', `mhg-${group.id}`);
    head.innerHTML = uiIcon('chevron-down', 'mh-fold');
    const text = document.createElement('span');
    text.className = 'mh-group-text';
    const title = document.createElement('b'), note = document.createElement('span');
    title.textContent = group.title;
    note.textContent = `${group.items.length} ${win ? 'на этом компьютере' : 'на этом Маке'}`;
    text.append(title, note);
    head.append(text);
    head.onclick = () => fold(group.id, open);
    const secHead = document.createElement('h3');
    secHead.className = 'mh-sec-head';
    secHead.textContent = group.title;
    const rows = document.createElement('div');
    rows.className = 'mh-rows';
    rows.id = `mhg-${group.id}`;
    rows.hidden = !open;
    rows.append(...group.items.map(row));
    if (win && group.withLinks) rows.append(linksRow());
    box.append(head, secHead, rows);
    return box;
  }
  function fold(id, shut) {
    if (shut) folded.add(id); else folded.delete(id);
    localStorage.setItem(FOLD_KEY, JSON.stringify([...folded]));
    drawEnvs();
  }
  let shown = [];
  const filters = $('mhFilters');
  let programFilter = 'all', filteredBrowserReady;
  // Filter in place. A row may own an open Dock confirmation, a running task or an inspection result.
  function filterPrograms(next = programFilter) {
    const browser = $('mhBrowser');
    filteredBrowserReady = browserReady;
    const sets = { all: [browser], installed: browserReady ? [browser] : [], apps: [browser], agents: [] };
    for (const button of envs.querySelectorAll('.mh-row')) {
      const entry = button.closest('.mh-item') || button;
      const group = button.closest('.mh-group').dataset.group;
      const id = button.dataset.env;
      const kind = button.dataset.kind || '';
      sets.all.push(entry);
      if (group === 'ide' || kind === 'app' || kind === 'code' || kind === 'jetbrains') sets.apps.push(entry);
      if (group === 'autonomous' || group === 'agent' || kind === 'agent' || kind === 'autonomous' || id === 'cage' || id === 'terminal') sets.agents.push(entry);
      if (!/^(install|web|get)-/.test(id) && id !== 'freehand' && (id !== 'cage' || cage.exists)) sets.installed.push(entry);
    }
    programFilter = sets[next].length ? next : 'all';
    for (const button of filters.children) {
      const key = button.dataset.filter;
      button.hidden = !sets[key].length;
      button.setAttribute('aria-pressed', String(key === programFilter));
      button.firstElementChild.textContent = sets[key].length;
    }
    filters.hidden = !scanned;
    const visible = new Set(sets[programFilter]);
    for (const entry of sets.all) entry.hidden = !visible.has(entry);
    for (const group of envs.children) {
      group.hidden = !group.querySelector('.mh-rows > :is(.mh-row, .mh-item):not([hidden])');
    }
    linkBox.hidden = programFilter !== 'all';
    $('mhSum').hidden = programFilter !== 'all';
  }
  filters.addEventListener('click', event => {
    const button = event.target.closest('button[data-filter]');
    if (button) filterPrograms(button.dataset.filter);
  });
  $('mhFoldAll').onclick = () => {
    const all = shown.every(id => folded.has(id));
    folded = new Set(all ? [] : shown);
    localStorage.setItem(FOLD_KEY, JSON.stringify([...folded]));
    drawEnvs();
  };
  function drawEnvs(list = tools) {
    if (tools.length && agInventory(tools) !== agInventory(list)) ag.invalidate();
    tools = list;
    // a found app's icon is a picture (`img`); `icon` is for the built-in glyphs.
    // The 3 main AI bosses (Antigravity + bypass, Claude cage/terminal/desktop, ChatGPT/Codex) always come first;
    // OpenCode, Hermes, and OpenClaw stay grouped into «Автономные агенты» on both Windows and macOS.
    const extras = win ? (cage.supported ? [cageRow(), ...(cage.exists ? [freehandRow()] : [])] : []) : [TERMINAL];
    const allItems = [
      ...extras,
      ...tools.map(({ icon, glyph, ...x }) => ({ ...x, img: icon, icon: icon ? null : glyph })),
    ];
    const groupOf = x => bossRank(x.id) > 0 ? 'boss' : (AUTONOMOUS_IDS.has(x.id) ? 'autonomous' : x.kind);
    const groups = GROUPS.map(g => {
      const items = allItems.filter(x => g.kinds.includes(groupOf(x)));
      if (g.id === 'bosses') items.sort((a, b) => bossRank(a.id) - bossRank(b.id));
      return { ...g, items, withLinks: false };
    }).filter(g => g.items.length);
    const linkHost = groups.find(g => g.id === 'ide') || groups[groups.length - 1];
    if (linkHost) linkHost.withLinks = true;
    shown = groups.map(g => g.id);
    const top = envs.scrollTop;
    envs.replaceChildren(...groups.map(card));
    filterPrograms();
    envs.scrollTop = top;
    $('mhFoldAll').textContent = shown.every(id => folded.has(id)) ? 'Показать все' : 'Скрыть все';
    $('mhSum').textContent = scanned && !shown.includes('ide') && !shown.includes('bosses')
      ? `IDE на ${win ? 'этом компьютере' : 'этом Маке'} нет. Поставишь VS Code, Cursor или IDE от JetBrains — появятся здесь.` : '';
    render();
    moreBelow();
    document.dispatchEvent(new Event('app:programs-changed'));
  }


  // what is on this Mac: again when the window comes back (an app installed meanwhile shows up), not while one opens
  async function scan(forceReload = false) {
    if (envs.querySelector('[aria-busy="true"]')) return;
    lastScan = Date.now();
    const list = win ? await windowsPrograms(forceReload) : await macPrograms();
    scanned = true;
    if (!envs.querySelector('[aria-busy="true"]')) drawEnvs(list || []);
  }
  // The pill already says «Установить». Keep the second line about what will open and where.
  function catalogSubtitle(c) {
    if (c.id === 'hermes') return 'NousResearch · через прокси';
    if (c.id === 'codex') return 'ChatGPT в консоли через прокси';
    if (c.id === 'agy') return 'Команда agy · через прокси';
    if (c.id === 'antigravity') return win ? 'Установка и настройка' : 'Установка в ~/Applications и настройка';
    if (!win && c.kind === 'app') return 'Установка в ~/Applications через прокси';
    return c.kind === 'agent' ? 'Запуск в терминале через прокси' : 'Установка и запуск через прокси';
  }
  // macOS: installed apps & CLI agents from Rust, plus every catalogue program not yet installed (one-click install
  // through the profile relay), plus ChatGPT in the Antidex browser.
  async function macPrograms() {
    const [found, catalog] = await Promise.all([
      invoke('claude_envs').catch(() => []),
      invoke('install_catalog').catch(() => []),
    ]);
    const missing = (catalog || []).map(c => {
      const isAgent = c.kind === 'agent' || c.kind === 'autonomous';
      if (isAgent) AGENT_INSTALLS.add(c.id);
      TASK_STEPS[`install-${c.id}`] = ['download', 'verify', 'install', 'setup'];
      if (!INSTALLED_AS[`install-${c.id}`]) {
        INSTALLED_AS[`install-${c.id}`] = isAgent ? `agent-${c.id}` : `code-${c.id}`;
      }
      return {
        id: `install-${c.id}`,
        name: c.name,
        kind: c.kind,
        icon: null,
        glyph: isAgent ? 'terminal' : null,
        sub: catalogSubtitle(c),
      };
    });
    return [
      ...(found || []),
      ...missing,
      { id: 'web-chatgpt', name: 'ChatGPT в браузере', kind: 'app', icon: null, sub: 'Вход сохраняется в профиле' },
    ];
  }
  // Windows: the programs the connect scan found (connect.js), as places like the Mac's
  async function windowsPrograms(forceReload = false) {
    const programs = window.connectPrograms;
    if (!programs) return [];
    await (forceReload && programs.reload ? programs.reload() : programs.ensure()).catch(() => {});
    const g = programs.groups();
    const env = (t, kind) => ({ id: t.id, name: t.name, kind, icon: t.icon || null, glyph: kind === 'app' ? null : 'terminal',
                                sub: t.id === 'codex' ? 'ChatGPT в консоли · через прокси профиля' : t.summary || 'Откроется через прокси профиля',
                                shortcut: !!t.path && !t.command && !t.xcode && t.id !== 'browser' });
    // a program Antidex can install itself and that is not here yet (installs.rs): Antigravity
    const install = g.apps.some(t => t.id === 'antigravity' && t.path) ? []
      : [{ id: 'install-antigravity', name: 'Antigravity', kind: 'app', icon: null, glyph: 'caret', sub: catalogSubtitle({ id: 'antigravity' }) }];
    const has = id => g.apps.some(t => t.id === id && t.path);
    const get = [
      ...(has('claude') ? [] : [{ id: 'install-claude-desktop', name: 'Claude Desktop', kind: 'app', icon: null,
        sub: 'Установка и запуск через прокси' }]),
      ...(has('chatgpt') ? [] : [{ id: 'get-chatgpt-desktop', name: 'ChatGPT для Windows', kind: 'app', icon: null,
        sub: 'Нажми «Получить» в Microsoft Store' }]),
    ];
    // Antigravity CLI (agy): Antidex installs it like the official script, through the proxy
    // Codex CLI (ChatGPT in the console): OpenAI's Windows build from its GitHub release, through the proxy
    if (!g.consoles.some(t => t.id === 'codex' && (t.path || t.command))) {
      get.push({ id: 'install-codex', name: 'Codex CLI', kind: 'agent', icon: null, sub: catalogSubtitle({ id: 'codex' }) });
    }
    if (!g.consoles.some(t => t.id === 'agy' && (t.path || t.command))) {
      get.push({ id: 'install-agy', name: 'Antigravity CLI', kind: 'agent', icon: null, glyph: 'caret', sub: catalogSubtitle({ id: 'agy' }) });
    }
    const seenInstall = new Set([...install, ...get].map(x => x.id));
    for (const c of await invoke('install_catalog').catch(() => []) || []) {
      const installId = `install-${c.id}`;
      const installedId = INSTALLED_AS[installId] || c.id;
      if (seenInstall.has(installId)) continue;
      if (g.apps.some(t => (t.id === c.id || t.id === installedId) && t.path)
        || g.consoles.some(t => (t.id === c.id || t.id === installedId) && (t.path || t.command))) continue;
      seenInstall.add(installId);
      const isAgent = c.kind === 'agent' || c.kind === 'autonomous';
      if (isAgent) AGENT_INSTALLS.add(c.id);
      const sub = catalogSubtitle(c);
      get.push({ id: `install-${c.id}`, name: c.name, kind: c.kind, icon: null, glyph: isAgent ? 'terminal' : null, sub });
      TASK_STEPS[`install-${c.id}`] = ['download', 'verify', 'install', 'setup'];
      INSTALLED_AS[`install-${c.id}`] = c.id;
    }
    const web = [...get, { id: 'web-chatgpt', name: 'ChatGPT в браузере', kind: 'app', icon: null, sub: 'Вход сохраняется в профиле' }];
    return [...g.apps.filter(t => t.path).map(t => env(t, 'app')), ...install, ...web,
            ...g.consoles.filter(t => t.path || t.command).map(t => env(t, t.id === 'terminal' ? 'terminal' : 'agent'))];
  }
  document.addEventListener('connect:loaded', () => { if (win && !envs.querySelector('[aria-busy="true"]')) scan(false); });
  window.addEventListener('focus', () => { if (Date.now() - lastScan > 5000) scan(true); });
  document.addEventListener('app:browser-error', e => { if (tab === 'connect') hint(launchErrorMessage(e.detail), 'err'); });
  // a soft edge at the bottom while there is more to scroll
  const moreBelow = () => envs.classList.toggle('more', envs.scrollTop + envs.clientHeight < envs.scrollHeight - 2);
  envs.addEventListener('scroll', moreBelow, { passive: true });
  new ResizeObserver(moreBelow).observe(envs);

  function remember(id) {
    last = id;
    localStorage.setItem(LAST_KEY, id);
    for (const r of envs.querySelectorAll('.mh-row')) r.classList.toggle('on', r.dataset.env === id);
  }
  $('mhBrowser').onclick = () => { hint(''); $('homeBrowser').click(); };
  $('mhRetry').onclick = () => { hint(''); $('homeCheck').click(); };
  $('mhSupport').onclick = () => $('supportOpen').click();
  async function openEnv(env, button) {
    if (env.id === 'cage') return openCage(button);
    if (env.id === 'freehand') return openFreehand(button);
    if (env.id.startsWith('install-')) return installProgram(env.id.slice('install-'.length), button);
    if (env.id.startsWith('web-') || env.id.startsWith('get-')) return openWeb(env, button);
    const macAgent = !win && env.id.startsWith('agent-');
    if (busy || !ready() || (!isOn() && !macAgent)) return;
    const op = profileOperation();
    button.setAttribute('aria-busy', 'true');
    button.disabled = true;
    hint(env.id === 'terminal' ? 'Открываю Терминал…' : `Открываю ${env.name}…`);
    try {
      if (win) {
        const outcome = await window.connectPrograms.start(env.id);
        if (!op.valid()) return;
        const status = outcome?.status ?? outcome;
        if (status === 'cancelled') { hint(outcome.message || 'Запуск отменён'); return; }
        if (status === 'busy') { hint(outcome.message || 'Шлюз занят. Повтори запуск позже.'); return; }
        if (status !== 'started') {
          hint(outcome?.message || outcome?.error || 'Не удалось запустить программу через прокси.', 'err');
          return;
        }
        hint(env.id === 'terminal' ? 'Терминал открыт: всё, что в нём запускается, идёт через прокси'
          : env.command ? `${env.name} запущен через прокси`
          : `${env.name} запущен, проверяю соединения через прокси…`, env.id === 'terminal' || env.command ? 'ok' : '');
      }
      else {
        const args = { id: op.id, env: env.id, folder: folder || null };
        const result = await (isAgCli(env.id) ? ag.launch(true, 'claude_open', args) : invoke('claude_open', args));
        if (!op.valid()) return;
        hint(result, 'ok');
      }
      remember(env.id);
    }
    catch (e) { if (op.valid()) hint(launchErrorMessage(e), 'err'); }
    finally {
      button.removeAttribute('aria-busy');
      render();
      if (env.id.startsWith('code-')) scan();   // the extension may be in now
    }
  }

  // a site in the Antidex browser: the browser has its own proxy and fingerprint, so it does not wait for the switch
  const WEB = { 'web-chatgpt': 'https://chatgpt.com/', 'get-claude-desktop': 'https://claude.ai/download', 'get-chatgpt-desktop': 'https://apps.microsoft.com/detail/9PLM9XGG6VKS' };
  async function openWeb(env, button) {
    if (button.getAttribute('aria-busy') === 'true') return;
    if (env.id === 'get-chatgpt-desktop') {
      button.setAttribute('aria-busy', 'true');
      button.disabled = true;
      try { await invoke('open_store', { product: '9PLM9XGG6VKS' }); hint('Microsoft Store открыт: нажми «Получить» у ChatGPT', 'ok'); }
      catch (e) { hint(launchErrorMessage(e), 'err'); }
      finally { button.removeAttribute('aria-busy'); render(); }
      return;
    }
    if (!current || gateNeeded()) { hint('Сначала подключи прокси: сайт открывается только через него', 'err'); return; }
    const op = profileOperation();
    button.setAttribute('aria-busy', 'true');
    button.disabled = true;
    hint(`Открываю ${env.name} в браузере Antidex…`);
    try {
      await invoke('open_link', { url: WEB[env.id], id: op.id });
      if (!op.valid()) return;
      hint(`${env.name} открыт в браузере Antidex`, 'ok');
      remember(env.id);
    } catch (e) { if (op.valid()) hint(launchErrorMessage(e), 'err'); }
    finally { button.removeAttribute('aria-busy'); render(); }
  }

  // the terminal's strict mode closes the console agents found on this PC: a new one (agy) makes it stale, so it is made
  // again at once (one administrator prompt) when it was on
  let terminalStrictQueued = false;
  async function refreshTerminalStrict(op) {
    if (strictBusy.has('terminal')) {
      terminalStrictQueued = true;
      return;
    }
    try { await window.connectPrograms?.reload?.(); }
    catch (e) {
      if (op.valid()) hint(`Не удалось пересканировать программы для строгого режима: ${launchErrorMessage(e)}`, 'err');
      return;
    }
    if (strictBusy.has('terminal')) {
      terminalStrictQueued = true;
      return;
    }
    const terminal = window.connectPrograms?.tool('terminal');
    if (terminal?.strict !== 'stale') return;
    setStrictBusy('terminal', true);
    try {
      if (op.valid()) hint('Обновляю строгий режим терминала, чтобы он закрыл и новый агент: Windows спросит права администратора');
      // The interactive switch requires a checked profile. Repairing an existing local rule does not.
      if (typeof hasWorkingProfile === 'function' && !hasWorkingProfile()) {
        await invoke('connect_strict', { tool: 'terminal', path: terminal.path, on: true });
        await window.connectPrograms.reload();
        if (window.connectPrograms.tool('terminal')?.strict !== 'on') throw new Error('Не удалось подтвердить правило брандмауэра');
      } else {
        await window.connectPrograms.strict('terminal', true);
        if (window.connectPrograms.tool('terminal')?.strict !== 'on') throw new Error('Не удалось подтвердить правило брандмауэра');
      }
      if (op.valid()) hint('Строгий режим терминала обновлён: новый агент тоже не выйдет мимо прокси', 'ok');
    } catch (e) { if (op.valid()) hint(`Строгий режим терминала не обновился: ${launchErrorMessage(e)}. Включи его заново в строке терминала`, 'err'); }
    finally { setStrictBusy('terminal', false); }
  }

  // ---------- a long task (installing a program, building the cage) shows in its own row: «Шаг 2 из 5 · Создаю
  // машину», what it is doing now, and a bar; a copper dot on «Программы» in the sidebar while one runs. The line
  // under the switch on the home says it too.
  function taskUpdate(id, p) {
    const steps = TASK_STEPS[id] || [p.step || 'run'], step = Math.max(0, steps.indexOf(p.step)), old = tasks.get(id);
    const since = old && old.step === step && old.since ? old.since : Date.now();
    tasks.set(id, { steps, step, since, label: p.label || '', text: p.text || '', done: p.done || 0, total: p.total || 0, state: p.state || 'run' });
    paintTask(id);
  }
  const lasted = ms => { const s = Math.floor(ms / 1000); return s < 60 ? `${s} с` : `${Math.floor(s / 60)} мин ${s % 60} с`; };
  setInterval(() => { for (const [id, t] of tasks) if (t.state === 'run') paintTask(id); }, 1000);
  function taskEnd(id, state, text) {
    const t = tasks.get(id) || { steps: TASK_STEPS[id] || ['run'], step: 0, label: '', done: 0, total: 0 };
    const ids = state === 'done' && id.startsWith('install-') ? [id, INSTALLED_AS[id] || id.slice('install-'.length)] : [id];
    for (const each of ids) {
      tasks.set(each, { ...t, state, text, step: state === 'done' ? t.steps.length - 1 : t.step });
      paintTask(each);
      if (state === 'done') setTimeout(() => { if (tasks.get(each)?.state === 'done') { tasks.delete(each); paintTask(each); } }, 8000);
    }
  }
  function paintTask(id) {
    const t = tasks.get(id);
    document.querySelector('#tabs [data-tab="connect"]')?.classList.toggle('working', [...tasks.values()].some(x => x.state === 'run'));
    const row = document.querySelector(`#mhEnvs .mh-row[data-env="${CSS.escape(id)}"]`);
    if (!row) return;
    const sub = row.querySelector('.mh-row-text > span');
    let bar = row.querySelector('.mh-progress');
    row.classList.toggle('is-working', !!t && t.state === 'run');
    row.classList.toggle('is-failed', t?.state === 'fail');
    row.classList.toggle('is-done', t?.state === 'done');
    if (!t) {
      bar?.remove();
      const strict = row.closest('.mh-item')?.querySelector('input[data-strict-row]');
      if (sub && strict) sub.textContent = strictWord(window.connectPrograms?.tool(id));
      else if (sub && row.title) sub.textContent = row.title;
      return;
    }
    const n = t.steps.length, inStep = t.total ? Math.min(1, t.done / t.total) : t.state === 'done' ? 1 : .35;
    const share = t.state === 'done' ? 1 : (t.step + inStep) / n;
    if (sub) sub.textContent = t.state === 'fail' ? t.text
      : t.state === 'done' ? `✓ ${t.text || 'Готово'}`
      : `Шаг ${t.step + 1} из ${n} · ${t.label}${t.text ? ' — ' + t.text : ''}${t.since && Date.now() - t.since > 10000 ? ` · идёт ${lasted(Date.now() - t.since)}` : ''}`;
    if (t.state === 'done') { bar?.remove(); return; }
    if (!bar) { bar = document.createElement('span'); bar.className = 'mh-progress'; bar.innerHTML = '<i></i>'; row.append(bar); }
    bar.firstChild.style.transform = `scaleX(${share})`;
    bar.dataset.state = t.state;
  }

  // ---------- Windows: a program Antidex installs (install_program): through the relay, signature checked, a silent
  // install, then optional shortcut management. The steps show in its row and in the line under the switch.
  const PHONE_ONLY_INSTALLS = new Set(['caddy', 't3-cli']);
  const installs = new Map();
  listen('install-step', ({ payload: p }) => {
    if (!p || PHONE_ONLY_INSTALLS.has(p.program)) return;
    const op = installs.get(p.program);
    if (op && !op.valid()) return;
    hint(`${p.label}: ${p.text}`);
    taskUpdate(p.program === 'freehand' ? 'freehand' : `install-${p.program}`, p);
  }).catch(() => {});
  async function installProgram(program, button) {
    if (busy || installs.has(program)) { hint('Подожди: Antidex ещё занят предыдущим действием'); return; }
    if (!ready()) { const why = 'Сначала подключи прокси: программа скачивается только через него'; hint(why, 'err'); taskEnd(`install-${program}`, 'fail', why); return; }
    const op = profileOperation();
    installs.set(program, op);
    button.setAttribute('aria-busy', 'true');
    button.disabled = true;
    taskUpdate(`install-${program}`, { step: 'download', label: 'Скачиваю', text: 'Ищу последнюю версию' });
    try {
      const done = await invoke('install_program', { id: op.id, program });
      const agent = AGENT_INSTALLS.has(program);
      if (op.valid()) {
        hint(done, 'ok');
        taskEnd(`install-${program}`, 'done', agent
          ? (win ? 'Установлено: откроется в терминале через прокси' : 'Установлено: откроется в Терминале через прокси')
          : (win ? 'Установлено. Ярлык можно подключить в карточке программы' : 'Установлено в ~/Applications'));
      }
      if (win && agent) await refreshTerminalStrict(op);
    } catch (e) {
      if (!op.valid()) return;
      const why = launchErrorMessage(e);
      hint(why, 'err');
      taskEnd(`install-${program}`, 'fail', why);
    } finally {
      installs.delete(program);
      if (!op.valid()) { tasks.delete(`install-${program}`); paintTask(`install-${program}`); }
      button.removeAttribute('aria-busy');
      // The installed program is local to the computer, even if its initiating profile changed.
      scan(win);
    }
  }

  // ---------- Windows: «Клетка для Claude» (cage_create / cage_open).
  let cageOperation = null;
  async function refreshCage(op) {
    if (!win) return;
    const status = await invoke('cage_status').catch(() => cage);
    if (op && !op.valid()) return;
    cage = status;
    $('cageSettings').hidden = !cage.exists && !cage.leftover;   // a rule kept from a failed attempt is removed here too
    drawEnvs();
  }
  listen('cage-step', ({ payload: p }) => {
    if (!p || (cageOperation && !cageOperation.valid())) return;
    hint(`${p.label}${p.text ? ': ' + p.text : ''}`, p.state === 'fail' ? 'err' : p.state === 'done' && p.step === 'check' ? 'ok' : '');
    if (p.state === 'fail') taskEnd('cage', 'fail', p.text || p.label); else taskUpdate('cage', p);
  }).catch(() => {});
  async function openCage(button) {
    const refuse = why => { hint(why, 'err'); taskEnd('cage', 'fail', why); };
    if (busy) { hint('Подожди: Antidex ещё занят предыдущим действием'); return; }
    if (!ready() || !isOn()) { refuse('Сначала включи защиту кнопкой на странице «Прокси»: клетка выходит в сеть только через прокси'); return; }
    if (cage.problem) { refuse(cage.problem); return; }
    if (!cage.wsl) { refuse('Для клетки нужен WSL 2: в PowerShell от администратора выполни wsl --install и перезагрузи компьютер'); return; }
    if (cageOperation || tasks.get('cage')?.state === 'run') { hint('Клетка уже создаётся: ход виден в её строке'); return; }
    const op = profileOperation();
    cageOperation = op;
    const canOpen = () => op.valid() && isOn() && !busy;
    button.setAttribute('aria-busy', 'true');
    button.disabled = true;
    try {
      await refreshCage(op);
      if (!canOpen()) return;
      if (cage.building) { hint('Клетка уже создаётся: подожди, пока закончится'); taskUpdate('cage', { step: 'install', label: 'Создаю клетку', text: 'идёт, окно Antidex перезагружалось' }); return; }
      tasks.delete('cage');
      if (!cage.exists) {
        const confirmed = await confirmCage();
        if (!canOpen()) return;
        if (!confirmed) { hint(''); return; }
        hint('Скачиваю Debian…');
        taskUpdate('cage', { step: 'download', label: 'Скачиваю Debian', text: 'Через прокси, с проверкой подписи' });
        await invoke('cage_create', { id: op.id, project: null });
        if (!canOpen()) return;
        taskEnd('cage', 'done', 'Клетка готова');
      }
      await invoke('cage_open', { id: op.id });
      if (!canOpen()) return;
      hint('Клетка открыта: в её окне набери claude', 'ok');
      remember('cage');
    } catch (e) {
      if (op.valid()) refuse(launchErrorMessage(e));
    } finally {
      cageOperation = null;
      if (!canOpen()) { tasks.delete('cage'); paintTask('cage'); }
      button.removeAttribute('aria-busy');
      button.disabled = false;
      refreshCage();
    }
  }
  // a link a program (or the cage) handed to the Antidex browser: said in the line under the switch
  listen('claude-go:link', ({ payload }) => {
    if (payload === true) hint('Ссылка открыта в браузере Antidex', 'ok');
    else if (payload === 'refused') hint('Antidex не открыл ссылку из программы: это не страница входа. Если она нужна, скопируй её из окна программы', 'err');
    else hint('Не удалось открыть ссылку в браузере Antidex: скопируй её из окна программы', 'err');
  }).catch(() => {});
  // Freehand in the cage: installed there on the first press (its steps in its row), then opened like the cage
  async function openFreehand(button) {
    if (busy) { hint('Подожди: Antidex ещё занят предыдущим действием'); return; }
    if (!ready() || !isOn()) { hint('Сначала включи защиту кнопкой на странице «Прокси»: клетка выходит в сеть только через прокси', 'err'); return; }
    if (installs.has('freehand') || tasks.get('freehand')?.state === 'run') { hint('Freehand уже ставится: ход виден в его строке'); return; }
    const op = profileOperation();
    installs.set('freehand', op);
    tasks.delete('freehand');
    button.setAttribute('aria-busy', 'true');
    button.disabled = true;
    hint('Открываю клетку…');
    try {
      const done = await invoke('cage_freehand', { id: op.id });
      if (!op.valid()) return;
      if (tasks.has('freehand')) taskEnd('freehand', 'done', 'Поставлен в клетку');
      hint(done, 'ok');
      remember('freehand');
    } catch (e) {
      if (!op.valid()) return;
      const why = launchErrorMessage(e);
      hint(why, 'err');
      if (tasks.has('freehand')) taskEnd('freehand', 'fail', why);
    } finally {
      installs.delete('freehand');
      if (!op.valid()) { tasks.delete('freehand'); paintTask('freehand'); }
      button.removeAttribute('aria-busy');
      render();
    }
  }
  // what building the cage does, how long and how big, with «Создать клетку» and «Отмена»
  function confirmCage() {
    const modal = $('cageConfirm');
    hint('Подтверди создание клетки в окне');
    return new Promise(resolve => {
      const done = yes => { modal.hidden = true; document.removeEventListener('keydown', esc); resolve(yes); };
      const esc = e => { if (e.key === 'Escape') done(false); };
      $('cageConfirmYes').onclick = () => done(true);
      $('cageConfirmNo').onclick = () => done(false);
      modal.onclick = e => { if (e.target === modal) done(false); };
      document.addEventListener('keydown', esc);
      modal.hidden = false;
      $('cageConfirmYes').focus();
    });
  }
  const removeConfirm = $('cageRemoveConfirm');
  $('cageRemove').onclick = () => { removeConfirm.hidden = false; };
  $('cageRemoveNo').onclick = () => { removeConfirm.hidden = true; };
  $('cageRemoveYes').onclick = async () => {
    if (removeConfirm.hidden || $('cageRemove').disabled) return;
    removeConfirm.hidden = true;
    $('cageRemove').disabled = true;
    msg('cageRemoveMsg', '');
    try { await invoke('cage_remove'); msg('cageRemoveMsg', 'Клетка удалена', 'ok'); }
    catch (e) { msg('cageRemoveMsg', launchErrorMessage(e), 'err'); }
    finally { $('cageRemove').disabled = false; refreshCage(); }
  };
  refreshCage();

  // Re-read on every card open so an installer replacing a link is detected.
  async function inspectShortcut(card) {
    const button = $('pcShortcut'), note = $('pcShortcutNote');
    button.disabled = true;
    button.textContent = 'Проверяю…';
    note.textContent = '';
    try {
      const plan = await window.connectPrograms.shortcutPlan(card.env);
      if (pc !== card) return;
      card.plan = plan;
      button.textContent = plan.label;
      note.textContent = plan.note;
      button.disabled = !plan.action;
    } catch (error) {
      if (pc !== card) return;
      button.textContent = 'Недоступно';
      note.textContent = launchErrorMessage(error);
    }
  }

  const strictWord = tool => {
    const base = tool?.strict === 'on' ? 'Строгий режим включён'
      : tool?.strict === 'stale' ? 'После обновления включи строгий режим заново' : 'Строгий режим выключен';
    return tool?.shortcut_managed ? `${base} · Ярлык через Antidex` : base;
  };
  function setStrictBusy(id, pending) {
    if (pending) strictBusy.add(id); else strictBusy.delete(id);
    paintRowStrict(id);
    if (pc?.env.id === id) paintProgramCard();
    if (id === 'terminal' && !pending && terminalStrictQueued) {
      terminalStrictQueued = false;
      queueMicrotask(() => refreshTerminalStrict(profileOperation()));
    }
  }
  // the row's switch and its line follow the program's strict state (after the row's or the card's switch)
  function paintRowStrict(id) {
    const input = document.querySelector(`input[data-strict-row="${CSS.escape(id)}"]`);
    if (!input) return;
    const tool = window.connectPrograms.tool(id);
    input.checked = tool?.strict === 'on';
    input.disabled = input.indeterminate = strictBusy.has(id);
    const sub = input.closest('.mh-item')?.querySelector('.mh-row-text > span');
    if (sub) sub.textContent = strictWord(tool);
  }
  // the row's strict switch: the same firewall rule as the card's (one administrator prompt)
  async function setRowStrict(env, input) {
    if (strictBusy.has(env.id)) return;
    const want = input.checked;
    setStrictBusy(env.id, true);
    hint(want ? `Ставлю правило брандмауэра для ${env.name}: Windows спросит права администратора` : `Убираю правило брандмауэра для ${env.name}…`);
    try { await window.connectPrograms.strict(env.id, want); hint(want ? `${env.name}: строгий режим включён` : `${env.name}: строгий режим выключен`, 'ok'); }
    catch (e) { hint(launchErrorMessage(e), 'err'); }
    finally { setStrictBusy(env.id, false); }
  }
  // ---------- Windows: a program's card (direction A, screen 06): strict mode, sign-in links, the shortcut and «Запустить
  // через прокси». Opened by «…» at the row's end; the row itself still starts the program at once.
  let pc = null;   // { env, button, act }
  function paintProgramCard() {
    if (!pc) return;
    const tool = window.connectPrograms?.tool(pc.env.id);
    const app = $('pcApp');
    app.replaceChildren();
    const brand = !pc.env.img && window.brandIcon?.(pc.env.id);
    app.style.background = '';
    if (pc.env.img) { const img = new Image(); img.src = pc.env.img; img.alt = ''; app.className = 'mh-app img pc-app'; app.append(img); }
    else if (brand) { app.className = 'mh-app brand pc-app'; app.innerHTML = brand.svg; app.style.background = brand.tile; }
    else { app.className = 'mh-app letter pc-app'; app.textContent = pc.env.name[0]; }
    $('pcName').textContent = pc.env.name;
    const strictOk = !!tool?.can_strict;
    const pending = strictBusy.has(pc.env.id);
    $('pcStrictRow').hidden = !strictOk;
    $('pcStrict').checked = tool?.strict === 'on';
    $('pcStrict').disabled = $('pcStrict').indeterminate = pending;
    $('pcStrictSub').textContent = pending ? 'Меняю правило брандмауэра…'
      : tool?.strict === 'unknown' ? 'Не удалось проверить правило брандмауэра' : '';
    const s = linkState;
    const on = !!s?.registered && !!s?.chosen;
    $('pcLinksSub').textContent = on ? 'Включено для всех программ, запущенных через Antidex' : 'Выключено: вход откроется в обычном браузере';
    $('pcLinks').classList.toggle('pc-on', on);
    if (on) { $('pcLinks').innerHTML = uiIcon('check'); $('pcLinks').setAttribute('aria-label', 'Включено · как это работает'); }
    else { $('pcLinks').textContent = 'Включить'; $('pcLinks').removeAttribute('aria-label'); }
    $('pcLaunch').disabled = pending || busy || !isOn() || !ready();
    $('pcLaunch').title = isOn() ? '' : 'Сначала включи кнопку на главном экране';
  }
  function openProgramCard(env, button, act) {
    pc = { env, button, act };
    inspectShortcut(pc);
    msg('pcMsg', '');
    paintProgramCard();
    $('programCard').hidden = false;
    $('pcLaunch').focus();
  }
  function closeProgramCard() {
    $('programCard').hidden = true;
    pc?.act?.focus();
    pc = null;
  }
  $('programCardClose').onclick = closeProgramCard;
  $('pcStrict').onchange = async () => {
    const id = pc?.env.id;
    if (!id || strictBusy.has(id)) return;
    const want = $('pcStrict').checked;
    setStrictBusy(id, true);
    msg('pcMsg', want ? 'Ставлю правило брандмауэра: Windows спросит права администратора' : 'Убираю правило брандмауэра…');
    try {
      await window.connectPrograms.strict(id, want);
      if (pc?.env.id === id) msg('pcMsg', want ? 'Строгий режим включён' : 'Строгий режим выключен', 'ok');
    } catch (e) {
      if (pc?.env.id === id) msg('pcMsg', launchErrorMessage(e), 'err');
    } finally { setStrictBusy(id, false); }
  };
  $('pcLinks').onclick = () => {
    const s = linkState;
    if (s?.registered && s?.chosen) { $('linksHelp').hidden = false; $('linksHelpClose').focus(); }
    else setLinks(true).then(paintProgramCard);
  };
  $('pcShortcut').onclick = async () => {
    const card = pc;
    if (!card?.plan?.action) return;
    $('pcShortcut').disabled = true;
    try {
      const message = await window.connectPrograms.applyShortcut(card.env, card.plan);
      paintRowStrict(card.env.id);
      if (pc === card) msg('pcMsg', message, 'ok');
    } catch (error) {
      if (pc === card) msg('pcMsg', launchErrorMessage(error), 'err');
    } finally { if (pc === card) inspectShortcut(card); }
  };
  $('pcLaunch').onclick = () => { if (!pc) return; const { env, button } = pc; closeProgramCard(); openEnv(env, button); };

  // ---------- Windows: sign-in links from programs → the Antidex browser (links.rs). Windows lets only the person pick
  // the default browser: on registers Antidex and opens that page, off removes it and names the browser to pick back.
  // One line at the end of «Программы»: what it is, its state, the switch; «Подробнее» opens the steps.
  let linkState = null, linkBusy = false, linkNote = '';
  const linkBox = document.createElement('div');
  linkBox.className = 'mh-links';
  linkBox.innerHTML = `<span class="mh-app link" aria-hidden="true">${uiIcon('link')}</span>
    <span class="mh-row-text"><b>Ссылки входа → браузер Antidex</b><span class="mh-links-sub" role="status"></span><button type="button" class="mh-links-settings" hidden>Открыть настройки Windows</button></span>
    <button type="button" class="mh-row-act mh-links-more" aria-haspopup="dialog" title="Как это работает" aria-label="Как работают ссылки входа">${uiIcon('info')}</button>
    <label class="pl-switch mh-links-switch" title="Вход из программ откроется в браузере Antidex того профиля, из которого запущена программа"><input type="checkbox" role="switch" aria-label="Ссылки входа из программ открываются в браузере Antidex"><span></span></label>`;
  const linkSwitch = linkBox.querySelector('input'), linkSub = linkBox.querySelector('.mh-links-sub');
  const linkSettings = linkBox.querySelector('.mh-links-settings');
  const PREV_KEY = 'links.previous';   // the browser to pick back after «off» (Windows forgets it with the registration)
  function linksRow() {
    paintLinks();
    return linkBox;
  }
  // four states: on; waiting for Windows' choice of Antidex; off but Windows still points links at Antidex (they open
  // nowhere until the previous browser is picked back: admin-14's finding); off
  function paintLinks() {
    const s = linkState;
    const waiting = !!s?.registered && !s.chosen;
    const stale = !!s && !s.registered && !!s.chosen;
    const previous = s?.previous || localStorage.getItem(PREV_KEY);
    linkSwitch.checked = !!s?.registered;
    linkSwitch.disabled = linkBusy || !s;
    const text = linkNote || (!s ? 'Проверяю…'
      : s.registered && s.chosen ? 'Включено: вход откроется в профиле программы'
      : waiting ? 'Выбери Antidex в настройках Windows'
      : stale ? `Верни ${previous || 'прежний браузер'} в настройках Windows — пока ссылки не откроются`
      : 'Выключено');
    linkSub.textContent = text;
    linkSub.title = text;
    linkSub.hidden = !linkNote && !!s && !waiting && !stale;   // on / off: the switch says it (screen 05)
    if ((waiting || stale) && !linkNote) linkSub.dataset.kind = 'warn'; else delete linkSub.dataset.kind;
    linkSettings.hidden = !(waiting || stale) || linkBusy;
    if (s && !s.registered && !s.chosen) localStorage.removeItem(PREV_KEY);   // picked back: nothing to remember
  }
  async function refreshLinks() {
    if (!win || linkBusy) return;
    try { linkState = await invoke('link_status'); linkNote = ''; }
    catch (e) { linkNote = launchErrorMessage(e); }
    paintLinks();
  }
  async function setLinks(on) {
    if (linkBusy) return;
    linkBusy = true;
    linkNote = on ? 'Открываю настройки Windows…' : 'Убираю Antidex из браузеров…';
    paintLinks();
    try {
      linkState = await invoke(on ? 'link_enable' : 'link_disable');
      if (!on && linkState.previous) localStorage.setItem(PREV_KEY, linkState.previous);
      linkNote = on ? 'Выбери Antidex для http и https в Windows'
        : linkState.previous ? `Выключено · верни ${linkState.previous} в Windows` : 'Выключено · верни прежний браузер в Windows';
    } catch (e) { linkNote = ''; hint(launchErrorMessage(e), 'err'); }
    finally { linkBusy = false; }
    if (!linkNote) await refreshLinks(); else paintLinks();
  }
  linkSwitch.onchange = () => setLinks(linkSwitch.checked);
  linkSettings.onclick = () => invoke(linkState?.registered ? 'link_enable' : 'link_settings').catch(e => hint(launchErrorMessage(e), 'err'));
  linkBox.querySelector('.mh-links-more').onclick = () => { $('linksHelp').hidden = false; $('linksHelpClose').focus(); };
  $('linksHelpClose').onclick = () => { $('linksHelp').hidden = true; linkBox.querySelector('.mh-links-more').focus(); };
  // back from Windows' settings: the real state, not the note of the last step
  if (win) { window.addEventListener('focus', () => refreshLinks()); refreshLinks(); }

  // ---------- a VS Code-family program on the Mac (gui_apps.rs): started through the profile's proxy, and its Dock icon.
  // One status line, the chips, and «Подробнее» for the explanation. The program starts through the relay, which checks
  // the exit itself, so the switch is not needed here.
  function chip(text, kind = '') {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'mh-chip' + (kind ? ` ${kind}` : '');
    b.textContent = text;
    return b;
  }
  function strictPanel(env, rowSub = null) {
    const panel = document.createElement('div');
    panel.className = 'mh-strict';
    const line = document.createElement('p');
    line.className = 'mh-strict-line';
    const actions = document.createElement('div');
    actions.className = 'mh-strict-actions';
    const launch = chip('Запустить через прокси', 'primary');
    const dock = chip('Значок в Dock');
    const back = chip('Вернуть значок', 'ghost');
    const more = chip('Подробнее', 'ghost');
    back.hidden = true;
    more.setAttribute('aria-expanded', 'false');
    actions.append(launch, dock, back, more);
    const question = document.createElement('div');
    question.className = 'mh-strict-ask';
    question.hidden = true;
    const detail = document.createElement('p');
    detail.className = 'mh-strict-more';
    detail.hidden = true;
    detail.textContent = `${env.name} открывается через прокси профиля: сеть только через него, часовой пояс и язык страны выхода. ` +
      'Ссылки из программы, вход в Google тоже, откроются в браузере Antidex. Dock — панель внизу экрана. Значок «' + `${env.name} (Antidex)` + '» открывает ' +
      'программу через Antidex, обычный значок с панели уходит. Значок можно не ставить на панель: найди его через Cmd+Пробел. ' +
      'Если программа уже открыта без прокси, Antidex спросит, закрыть ли её.';
    panel.append(line, actions, question, detail);

    let working = false;
    const setWorking = on => {
      working = on;
      panel.dataset.busy = on ? '1' : '';
      for (const b of [launch, dock, back, more]) b.disabled = on || !ready();
    };
    const say = (text, kind = '') => {
      if (rowSub) {
        rowSub.textContent = text;
        if (kind) rowSub.dataset.kind = kind; else delete rowSub.dataset.kind;
        line.textContent = '';
        delete line.dataset.kind;
        return;
      }
      line.textContent = text;
      if (kind) line.dataset.kind = kind; else delete line.dataset.kind;
    };
    const offer = (text, label, run) => {
      question.replaceChildren();
      const words = document.createElement('span');
      words.textContent = text;
      const yes = chip(label, 'primary'), no = chip('Отмена', 'ghost');
      yes.onclick = () => { question.hidden = true; run(); };
      no.onclick = () => { question.hidden = true; };
      question.append(words, yes, no);
      question.hidden = false;
    };
    async function refresh() {
      const s = await invoke('gui_status', { tool: env.id }).catch(() => null);
      if (!s) return;
      say(s.line, s.open_without_proxy ? 'err' : '');
      back.hidden = !s.restorable;
    }
    async function start(restart = false) {
      if (working || !ready()) return;
      const op = profileOperation();
      setWorking(true);
      hint(`Открываю ${env.name} через прокси…`);
      try {
        const args = { id: op.id, tool: env.id, restart };
        const r = await (isAgDesktop(env.id) ? ag.launch(false, 'gui_strict_launch', args) : invoke('gui_strict_launch', args));
        if (!op.valid()) return;
        if (r.needs_restart) offer(r.message, 'Закрыть и открыть', () => { if (op.valid()) start(true); });
        else {
          window.connectPrograms.network(null);
          hint(r.message, 'ok');
        }
      } catch (e) {
        if (!op.valid()) return;
        window.connectPrograms.network(e, () => { if (op.valid()) start(false); });
        hint(launchErrorMessage(e), 'err');
      }
      finally { setWorking(false); refresh(); }
    }
    async function prepare() {
      if (working || !ready()) return;
      const op = profileOperation();
      setWorking(true);
      try {
        const name = await invoke('gui_dock_prepare', { id: op.id, tool: env.id });
        if (!op.valid()) return;
        offer(`Поставить значок «${name}» на панель внизу экрана (Dock) вместо обычного? Панель перезапустится. ` +
          `Значок можно не ставить на панель: найди его через Cmd+Пробел, набрав «${name}».`, 'Поставить', () => swap(op));
      } catch (e) { if (op.valid()) hint(launchErrorMessage(e), 'err'); }
      finally { setWorking(false); }
    }
    async function swap(op) {
      if (working || !op.valid()) return;
      setWorking(true);
      try {
        const result = await invoke('gui_dock_swap', { id: op.id, tool: env.id });
        if (op.valid()) hint(result, 'ok');
      } catch (e) { if (op.valid()) hint(launchErrorMessage(e), 'err'); }
      finally { setWorking(false); refresh(); }
    }
    function restore() {
      if (working || !ready()) return;
      offer('Вернуть прежний значок этой программы в Dock?', 'Вернуть', async () => {
        setWorking(true);
        try { hint(await invoke('gui_dock_restore', { tool: env.id }), 'ok'); }
        catch (e) { hint(launchErrorMessage(e), 'err'); }
        finally { setWorking(false); refresh(); }
      });
    }
    launch.onclick = () => start();
    dock.onclick = () => prepare();
    back.onclick = () => restore();
    more.onclick = () => {
      detail.hidden = !detail.hidden;
      more.setAttribute('aria-expanded', String(!detail.hidden));
    };
    panel.__start = () => start();
    setWorking(false);
    refresh();
    return panel;
  }
  // a program started from its Dock icon while Antidex was closed or in front: the result comes here
  listen('gui-launch', ({ payload }) => { if (payload?.message) hint(payload.message, 'err'); }).catch(() => {});

  // ---------- «Проверка защиты» (checks.rs): the list behind the pill under the switch. Antidex runs on the person's own
  // computer, so it proves what it set up: the exit, no network without the proxy, Claude only through Antidex, the
  // browser's settings. Run after the switch turns on, again when the window comes back (at most every 10 minutes),
  // and on opening the list (if older than a minute). A failure turns the pill into «Проверь защиту».
  const CHECK_ICON = { ok: 'check', fail: 'triangle-alert', skip: 'minus' };
  async function runChecks(force = false, fresh = 10 * 60 * 1000) {
    if (!ready() || checksRequest) return;
    const op = profileOperation(), id = op.id;
    const prev = checksByProfile.get(id);
    if (!force && prev?.at && Date.now() - prev.at < fresh) return;
    checksRequest = op;
    paintChecks();
    let result;
    try { result = await invoke('protection_checks', { id }); }
    catch (e) { result = { checks: [], passed: 0, failed: 0, report: '', error: launchErrorMessage(e) }; }
    if (checksRequest !== op) return;
    checksRequest = null;
    if (!op.valid()) return;
    checksByProfile.set(id, { ...result, at: result?.error ? 0 : Date.now() });
    paintChecks();
    render();
  }
  function paintChecks() {
    const checksBusy = !!checksRequest;
    const checks = currentChecks();
    const list = checks?.checks || [];
    const counted = list.filter(c => c.state !== 'skip').length;
    const sum = $('checksSum');
    sum.textContent = checksBusy ? 'Проверяю…' : checks?.error ? checks.error
      : !list.length ? 'Ещё не проверял' : checks.failed ? `Не прошло: ${checks.failed} из ${counted}` : `${checks.passed} из ${counted} проверок пройдено`;
    sum.dataset.kind = checksBusy || !list.length ? '' : checks.failed || checks.error ? 'err' : 'ok';
    $('checksRun').disabled = checksBusy;
    $('checksCopy').disabled = checksBusy || !checks?.report;
    $('checksList').replaceChildren(...list.map(c => {
      const li = document.createElement('li');
      li.className = 'check';
      li.dataset.state = c.state;
      li.innerHTML = uiIcon(CHECK_ICON[c.state] || 'minus', 'check-mark');
      const text = document.createElement('div');
      text.className = 'check-text';
      const title = document.createElement('b'), detail = document.createElement('span');
      title.textContent = c.title;
      detail.textContent = c.detail;
      text.append(title);
      if (c.state === 'ok') li.title = c.detail; else text.append(detail);
      if (c.state === 'fail' && c.fix) {
        const fix = document.createElement('span');
        fix.className = 'check-fix';
        fix.textContent = c.fix;
        text.append(fix);
      }
      li.append(text);
      return li;
    }));
  }
  $('mhState').onclick = () => {
    $('checksSheet').hidden = false;
    paintChecks();
    $('checksClose').focus();
    runChecks(false, 60 * 1000);
  };
  $('checksRun').onclick = () => runChecks(true);
  $('checksClose').onclick = () => { $('checksSheet').hidden = true; $('mhState').focus(); };
  $('checksCopy').onclick = async () => {
    const checks = currentChecks();
    if (!checks?.report) return;
    try { await navigator.clipboard.writeText(checks.report); $('checksSum').textContent = 'Отчёт скопирован: в нём только коды проверок, без адресов'; }
    catch { $('checksSum').textContent = 'Не удалось скопировать'; }
  };
  window.addEventListener('focus', () => { if (isOn()) runChecks(); });

  // ---------- the switch
  listen('claude-power', ({ payload }) => { if (busy) hint(String(payload)); }).catch(() => {});
  let routeStatusSeq = 0;
  async function reconcileRouteStatus() {
    const seq = ++routeStatusSeq;
    const s = await invoke('claude_route_status').catch(() => null);
    if (!s || seq !== routeStatusSeq) return;
    routeStatusLoaded = true;
    installed = !!s.installed; off = !!s.off; removed = !!s.removed;
  }
  async function toggle() {
    if (busy || !ready()) return;
    const op = profileOperation(), id = op.id;
    const turningOff = isOn();
    busy = true;
    busyLabel = turningOff ? 'Выключаю…' : 'Включаю…';
    render();
    if (turningOff) {
      checksRequest = null;
      checksByProfile.clear();
      paintChecks();
      try {
        await invoke('claude_power', { id, on: false });
        off = true;
        if (!op.valid()) return;
        syncFailed = false;
        hint('');
      } catch (e) {
        await reconcileRouteStatus();
        if (op.valid()) hint(launchErrorMessage(e), 'err');
      } finally {
        busy = false;
        render();
      }
      return;
    }
    hint('Проверяю прокси…');
    try {
      const r = await invoke('claude_power', { id, on: true });
      installed = true; off = false; removed = false;
      if (!op.valid()) return;
      synced = { id, ip: '' };
      syncFailed = false;
      busy = false;
      hint(r?.note || '', 'ok');
      runChecks(true);
    } catch (e) {
      await reconcileRouteStatus();
      if (!op.valid()) return;
      busy = false;
      const errText = launchErrorMessage(e);
      hint(isOn() ? `Защита включена, но установка не завершилась: ${errText}` : errText, 'err');
    } finally {
      busy = false;
      render();
      sync();
    }
  }
  dial.onclick = toggle;

  // ---------- the folder Claude starts in (⌥-click: back to the home folder) and the country row
  function showFolder() {
    $('mhFolderName').textContent = folder ? folder.split('/').filter(Boolean).pop() : 'Домашняя папка';
    $('mhFolder').title = folder ? `Claude откроется в ${folder}. Нажми, чтобы выбрать другую папку` : 'Claude откроется в домашней папке. Нажми, чтобы выбрать другую';
  }
  $('mhFolder').onclick = async e => {
    if (e.altKey) { folder = ''; localStorage.removeItem(FOLDER_KEY); showFolder(); return; }
    const dir = await invoke('claude_pick_folder').catch(() => null);
    if (dir) { folder = dir; localStorage.setItem(FOLDER_KEY, dir); showFolder(); }
  };

  $('goRemove').onclick = async () => {
    $('goRemove').disabled = true;
    msg('goRemoveMsg', '');
    try {
      msg('goRemoveMsg', await invoke('claude_route_remove'), 'ok');
      installed = false; off = false; removed = true;
      synced = { id: '', ip: '' };
    } catch (e) { msg('goRemoveMsg', launchErrorMessage(e), 'err'); }
    finally { $('goRemove').disabled = false; render(); }
  };

  // ---------- the protection follows the profile: another profile or a new exit IP rewrites the route
  let syncInFlight = false;
  let syncQueued = false;
  let routeStatusLoaded = false;
  async function sync() {
    if (!installed || busy || !ready()) return;
    const id = current.id;
    const ip = profileChecks.get(id)?.result?.exit?.ip || '';
    if (syncInFlight) { syncQueued = true; return; }
    if (synced.id === id && (!ip || ip === synced.ip)) return;
    // Clear cached target before starting so an A -> B -> A switch never short-circuits while B is in flight.
    synced = { id: '', ip: '' };
    const seq = ++syncSeq;
    syncInFlight = true;
    try {
      const updated = await invoke('claude_route_sync', { id });
      if (seq === syncSeq && current?.id === id) {
        if (!updated) {
          checksByProfile.delete(id);
          syncFailed = true;
          paintChecks();
          render();
          return;
        }
        synced = { id, ip };
        if (syncFailed) { syncFailed = false; render(); }
        if (isOn()) runChecks();
      }
    } catch {
      if (seq === syncSeq && current?.id === id) {
        synced = { id: '', ip: '' };
        checksByProfile.delete(id);
        syncFailed = true;
        paintChecks();
        render();
      }
    } finally {
      syncInFlight = false;
      if (syncQueued || (current && current.id !== id)) {
        syncQueued = false;
        sync();
      }
    }
  }
  // the first start: once a profile works, the protection is set up without the switch (macOS asks for the password
  // once). Not again after the person removed it; a declined password is asked again by the switch.
  async function autoEnable() {
    if (!routeStatusLoaded || win || installed || removed || autoTried || busy || !ready()) return;   // Windows: only the button, never by itself
    const c = profileChecks.get(current.id);
    if (!c || c.pending || !c.done || !c.result?.exit?.ip) return;
    autoTried = true;
    const op = profileOperation(), id = op.id;
    try {
      await invoke('claude_route_enable', { id });
      installed = true; off = false;
      if (op.valid()) synced = { id, ip: c.result.exit.ip };
    } catch { /* the switch tries again and shows why */ }
    render();
    sync();
  }

  new MutationObserver(render).observe($('homeCard'), { attributes: true, childList: true, characterData: true, subtree: true });
  for (const id of ['homeBrowser', 'installText']) new MutationObserver(render).observe($(id), { attributes: true, attributeFilter: ['disabled', 'hidden'] });
  function resetProfile() {
    selectedProfile = current?.id;
    ++profileEpoch;
    checksRequest = null;
    ++syncSeq;
    synced = { id: '', ip: '' };
    syncFailed = false;
    paintChecks();
    hint('');
  }
  const confirmedTrafficRuns = new Set();
  document.addEventListener('connect:traffic', ({ detail }) => {
    if (!detail || detail.profile !== current?.id) return;
    const t = detail.traffic;
    if (!t) return;
    if (t.foreign_proxy) {
      hint(`${detail.name}: подключена к стороннему локальному прокси. Закрой её и проверь настройки.`, 'err');
      return;
    }
    if (t.direct_count > 0) {
      hint(`${detail.name}: обнаружен выход мимо прокси (${t.direct_count}). Включи строгий режим.`, 'err');
      return;
    }
    if (t.attempts > 0 && !detail.strict) {
      hint(`${detail.name}: пытается выйти мимо прокси (${t.attempts}). Включи строгий режим.`, 'err');
      return;
    }
    if (t.via_proxy > 0 && detail.tool === last && !confirmedTrafficRuns.has(detail.runId)) {
      confirmedTrafficRuns.add(detail.runId);
      hint(detail.tool === 'claude'
        ? 'Claude работает через прокси. «Cowork» держи выключенным: его виртуальная машина ходит в сеть мимо правил Antidex'
        : `${detail.name} работает через прокси`, 'ok');
    }
  });
  document.addEventListener('app:account-reset', () => {
    checksByProfile.clear();
    confirmedTrafficRuns.clear();
    resetProfile();
    reconcileRouteStatus().then(render);
  });
  document.addEventListener('app:profile-changed', () => {
    if (selectedProfile !== current?.id) resetProfile();
    paintChecks();
    render();
    sync();
  });
  document.addEventListener('app:profile-check', () => {
    render();
    const c = current && profileChecks.get(current.id);
    if (c && !c.pending && c.done) { autoEnable(); sync(); }
  });
  document.addEventListener('app:account-changed', () => {
    render();
    reconcileRouteStatus().then(() => {
      render();
      if (isOn()) sync();
    });
  });
  // The compact title bar mirrors the sidebar's navigation and account controls.
  let tab = 'profile';
  const nav = $('barNav');
  function onTab(t) {
    tab = t || 'profile';
    // «Защищено» is said under the switch: the sidebar status would only repeat it on this page
    document.body.classList.toggle('on-home-go', tab === 'profile');
    const home = tab === 'profile';
    nav.title = home ? 'Настройки' : 'Назад';
    nav.setAttribute('aria-label', nav.title);
    nav.querySelector('use').setAttribute('href', home ? '#i-settings' : '#i-arrow-left');
  }
  nav.onclick = () => showTab(tab === 'profile' ? 'settings' : 'profile');
  document.addEventListener('app:tab-changed', e => onTab(e.detail));
  onTab(document.querySelector('.view:not([hidden])')?.id.replace('view-', ''));
  // the account pill mirrors the sidebar's account row: the picture, the end date (or «Войти»), the ring when live
  const acctRow = $('acct'), pill = $('barAcct');
  function mirrorAccount() {
    const title = acctRow.querySelector('.plan-title')?.textContent.trim() || 'Аккаунт';
    const sub = acctRow.querySelector('.plan-sub')?.textContent.trim() || '';
    $('barAcctText').textContent = acct.logged_in && sub && sub !== '…' ? sub : title;
    $('barAcctIcon').innerHTML = acctRow.querySelector('.plan-icon')?.innerHTML || '';
    pill.classList.toggle('live', acctRow.classList.contains('live'));
    pill.title = [title, sub].filter(Boolean).join(' · ');
  }
  new MutationObserver(mirrorAccount).observe(acctRow, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ['class'] });
  pill.onclick = () => acctRow.click();
  mirrorAccount();

  if (win) $('mhFolder').hidden = true;   // the folder is for Claude in the Mac's Terminal
  invoke('claude_route_status').then(s => {
    routeStatusLoaded = true;
    installed = !!s.installed; off = !!s.off; removed = !!s.removed;
    render();
    autoEnable();
    sync();
    if (isOn()) runChecks();
  }).catch(() => {});
  // the user's build: the compact landscape window of the design (direction A), once; wait for app_info so admin is never resized
  versionReady.then(() => {
    if (!isAdmin() && localStorage.getItem('go.size') !== '820x560') {
      localStorage.setItem('go.size', '820x560');
      try { const w = window.__TAURI__.window; w.getCurrentWindow().setSize(new w.LogicalSize(820, 560)); } catch { /* a fixed-size window */ }
    }
  }).catch(() => {});
  function revealProgram(id) {
    const button = envs.querySelector(`.mh-row[data-env="${CSS.escape(id)}"]`);
    if (!button) return null;
    if ((button.closest('.mh-item') || button).hidden) filterPrograms('all');
    const rows = button.closest('.mh-rows');
    if (rows.hidden) {
      rows.hidden = false;
      rows.closest('.mh-group').querySelector('.mh-group-head').setAttribute('aria-expanded', 'true');
    }
    (button.closest('.mh-item') || button).scrollIntoView({ block: 'center' });
    return button;
  }

  async function checkAntigravity() {
    showTab('connect');
    if (!scanned) await scan();
    const program = tools.find(t => isAgDesktop(t.id));
    const row = program && revealProgram(program.id);
    const button = row?.closest('.mh-item')?.querySelector('.ag-check');
    button?.focus({ preventScroll: true });
    if (!button) hint('Проверяю файлы Antigravity…');
    const status = await ag.check();
    if (!button && status) hint(`${status.title}. ${status.detail}`, status.state === 'applied' ? 'ok' : 'err');
  }

  // Expose the live «Программы» list (installed apps, Autonomous Agents, CLI agents, and one-click installable catalogue)
  // to the Ctrl+K / Cmd+K command palette.
  window.antidexPrograms = {
    checkAntigravity,
    list: () => {
      const extra = win ? (cage.supported ? [cageRow()] : []) : [TERMINAL];
      return [...extra, ...tools].map(t => ({
        id: t.id,
        name: t.name,
        kind: AUTONOMOUS_IDS.has(t.id) ? 'autonomous' : t.kind,
        install: t.id.startsWith('install-'),
        web: t.id.startsWith('web-'),
        badge: t.id.startsWith('install-') ? 'Установить' : t.id.startsWith('get-') ? 'В магазине' : t.id.startsWith('web-') ? 'В браузере' : '',
      }));
    },
    run: id => {
      showTab('connect');
      revealProgram(id)?.click();
    },
  };
  const quickAi = $('mhQuickAi');
  const aiMenu = $('mhAiMenu');
  let openBoss = null;

  function aiChoices(kind) {
    const byId = id => tools.find(t => t.id === id);
    const hasCockpit = win && !!window.connectPrograms?.tool('cockpit')?.path;
    if (kind === 'claude') {
      const cli = win ? (byId('claude-cli') || byId('terminal')) : (byId('agent-claude') || byId('install-claude') || TERMINAL);
      const desktop = win ? (byId('claude') || byId('install-claude-desktop')) : (byId('code-claude') || byId('app-claude') || byId('install-claude-desktop'));
      return [
        { label: 'Консоль (CLI)', sub: win ? 'строгий' : 'прокси', env: cli },
        ...(win ? [{ label: 'Клетка WSL', sub: cage.exists ? 'готова' : 'создать', id: 'cage' }] : []),
        { label: 'Claude Desktop', sub: desktop?.id?.startsWith('install-') ? 'установить' : '', env: desktop },
      ];
    }
    if (kind === 'codex') {
      const cli = win ? (byId('codex') || byId('install-codex')) : (byId('agent-codex') || byId('install-codex'));
      const desktop = win ? (byId('chatgpt') || byId('get-chatgpt-desktop') || byId('web-chatgpt')) : (byId('code-chatgpt') || byId('app-chatgpt') || byId('web-chatgpt'));
      return [
        { label: 'Codex CLI', sub: cli?.id === 'install-codex' ? 'установить' : (hasCockpit ? 'Cockpit' : ''), env: cli },
        { label: 'ChatGPT Desktop', sub: desktop?.id === 'chatgpt' || desktop?.id === 'code-chatgpt' || desktop?.id === 'app-chatgpt' ? '' : 'браузер / Store', env: desktop },
      ];
    }
    if (kind === 'gemini') {
      const cli = win ? (byId('agy') || byId('install-agy')) : (byId('agent-agy') || byId('install-agy'));
      const desktop = win ? (byId('antigravity') || byId('install-antigravity')) : (byId('code-antigravity') || byId('app-antigravity') || byId('install-antigravity'));
      return [
        { label: 'Antigravity CLI', sub: cli?.id === 'install-agy' ? 'установить' : (hasCockpit ? 'Cockpit' : ''), env: cli },
        { label: 'Antigravity IDE', sub: desktop?.id === 'install-antigravity' ? 'установить' : '', env: desktop },
      ];
    }
    return [];
  }

  function closeAiMenu() {
    openBoss = null;
    if (aiMenu) { aiMenu.hidden = true; aiMenu.replaceChildren(); }
    if (quickAi) for (const b of quickAi.querySelectorAll('.mh-ai-boss')) b.setAttribute('aria-expanded', 'false');
  }

  function renderAiMenu() {
    if (!aiMenu || !openBoss) return;
    aiMenu.replaceChildren();
    for (const item of aiChoices(openBoss)) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'mh-ai-choice';
      btn.setAttribute('role', 'menuitem');
      btn.append(document.createTextNode(item.label));
      if (item.sub) {
        const s = document.createElement('small');
        s.textContent = item.sub;
        btn.append(s);
      }
      const always = item.env?.id?.startsWith('install-') || item.env?.id?.startsWith('web-') || item.env?.id?.startsWith('get-');
      btn.disabled = busy || (!always && (!ready() || !isOn()));
      btn.onclick = async () => {
        closeAiMenu();
        if (item.id === 'cage') return openCage(btn);
        if (item.env) return openEnv(item.env, btn);
      };
      aiMenu.append(btn);
    }
    aiMenu.hidden = false;
  }

  function syncQuickAi(state) {
    if (!quickAi) return;
    const show = ready() && state !== 'warn';
    quickAi.classList.toggle('is-plain', !show);
    const cape = $('mhKingCape');
    if (cape) cape.toggleAttribute('hidden', !show);
    for (const b of quickAi.querySelectorAll('.mh-ai-boss')) {
      b.hidden = !show;
      b.disabled = busy;
      b.setAttribute('aria-expanded', String(show && b.dataset.ai === openBoss));
    }
    if (!show) { closeAiMenu(); return; }
    if (openBoss) renderAiMenu();
  }

  if (quickAi) {
    for (const b of quickAi.querySelectorAll('.mh-ai-boss')) {
      b.onclick = async e => {
        e.stopPropagation();
        if (openBoss === b.dataset.ai) { closeAiMenu(); return; }
        if (!scanned) await scan();
        openBoss = b.dataset.ai;
        syncQuickAi(power.dataset.state);
      };
    }
    document.addEventListener('click', e => {
      if (openBoss && !quickAi.contains(e.target) && (!aiMenu || !aiMenu.contains(e.target))) closeAiMenu();
    });
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && openBoss) closeAiMenu();
    });
  }

  drawEnvs();
  scan();
  showFolder();
  render();
})();
