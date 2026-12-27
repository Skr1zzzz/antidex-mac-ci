// Antidex UI: profiles, browser, check, settings (the Claude chat is in chat.js). Talks to the Rust core via Tauri.
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = id => document.getElementById(id);
const uiIcon = (name, extra = '') => `<svg class="icon${extra ? ' ' + extra : ''}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const isMac = navigator.platform.startsWith('Mac');
const isWindows = navigator.platform.startsWith('Win');
const shortcut = key => isMac ? `⌘${key}` : `Ctrl+${key}`;
if (isMac) {
  document.documentElement.dataset.platform = 'macos';
  document.querySelectorAll('[title*="Ctrl+"], [data-shortcut-copy]').forEach(el => {
    if (el.title) el.title = el.title.replace(/Ctrl\+/g, '⌘');
    if (el.hasAttribute('data-shortcut-copy')) el.textContent = el.textContent.replace(/Ctrl\+/g, '⌘');
  });
}

let profiles = [];
let current = null;
let browserReady = false;
let openingBrowserFor = null;
const browserOutcomes = new Map();
let acct = { logged_in: false, me: null };
let accountReady = false;

// ---------- theme
const systemScheme = matchMedia('(prefers-color-scheme: dark)');
let windowMaterialUpdate = Promise.resolve();
let materialRequest = 0;
function syncWindowMaterial() {
  const root = document.documentElement;
  const request = ++materialRequest;
  const dark = root.dataset.theme !== 'light';
  const useMica = false;   // plain solid surfaces: no native translucency
  if (!useMica) root.removeAttribute('data-mica');
  // Keep the native backdrop and the CSS in sync even when choices change before an IPC call returns.
  windowMaterialUpdate = windowMaterialUpdate.then(async () => {
    if (request !== materialRequest) return;
    const active = await invoke('set_window_material', {
      dark, followSystem: localStorage.getItem('theme') === 'system', useMica,
    }).catch(() => false);
    if (request === materialRequest) root.toggleAttribute('data-mica', useMica && active === true);
  });
}
function applyTheme(v) {
  // «Графит» is the dark theme (direction A); the green «Тёмная» theme is gone: it and a broken stored value fall back to it
  if (!['system', 'light', 'mono', 'graphite'].includes(v)) v = 'graphite';
  localStorage.setItem('theme', v);
  const root = document.documentElement;
  root.dataset.theme = v === 'system' ? (systemScheme.matches ? 'graphite' : 'light') : v;
  document.querySelectorAll('#theme button').forEach(b => {
    const selected = b.dataset.v === v;
    b.classList.toggle('on', selected);
    b.setAttribute('aria-pressed', String(selected));
  });
  syncWindowMaterial();
}
systemScheme.addEventListener('change', () => {
  if (localStorage.getItem('theme') === 'system') applyTheme('system');
});
document.querySelectorAll('#theme button').forEach(b => b.onclick = () => applyTheme(b.dataset.v));

// ---------- tabs
document.querySelectorAll('#tabs button[data-tab]').forEach(b => b.onclick = () => showTab(b.dataset.tab));
// ---------- edition (lib.rs EDITION): "admin" (our team) or "user"; set from app_info before anything else uses it
let edition = 'user';
// Existing chat links and debug shortcuts use the old section ids.
// Antidex is a launcher now: the chat, the editor and the plugins are gone, old links land on «Программы».
const TAB_ALIASES = new Map([['apps', 'connect'], ['claude', 'connect'], ['editor', 'connect'], ['plugins', 'connect'], ['ccfg', 'settings'], ['ai', 'settings']]);
function isAdmin() { return edition === 'admin'; }
function setEdition(e) {
  const previous = edition;
  edition = e === 'admin' ? 'admin' : 'user';
  document.documentElement.dataset.edition = edition;
  if (edition === previous) return;
  const developer = $('developerSettings');
  if (isAdmin()) $('settingsAdvanced').before(developer);
  else {
    $('advancedSettings').append(developer);
    $('settingsAdvanced').open = false;
    $('appsPicker').hidden = true;
  }
  for (const button of $('devMode').querySelectorAll('button')) button.disabled = !isAdmin();
  document.querySelectorAll('#profiles .p-sub').forEach((el, i) => textWithTitle(el, exitLabel(profiles[i])));
  renderProfile();
}
setEdition('user'); // hidden until app_info says otherwise: the user build never flashes admin tools

function showTab(t) {
  if (t === 'ccfg' && !isAdmin()) $('settingsAdvanced').open = true;
  t = TAB_ALIASES.get(t) || t;
  if (t === 'phone' && !acct.logged_in) return;
  if (!$('view-' + t)) return;
  const nav = t;
  document.querySelectorAll('#tabs button[data-tab]').forEach(b => {
    const active = b.dataset.tab === nav;
    b.classList.toggle('on', active);
    if (active) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.view').forEach(v => v.hidden = v.id !== 'view-' + t);
  document.dispatchEvent(new CustomEvent('app:tab-changed', { detail: t }));
}

// ---------- profiles
// a country is a two-letter ISO code; anything else the server might send is treated as no country
function isoCountry(c) { return typeof c === 'string' && /^[A-Za-z]{2}$/.test(c) ? c.toUpperCase() : ''; }
function flag(c) { return isoCountry(c) || '—'; }
// A round flag (flags/xx.png from flag-icons, MIT); the two letters stay if a country has no picture. A late
// picture never replaces what the box shows now (the box may have moved on to another country or the «+»).
function setFlag(box, c) {
  const code = isoCountry(c);
  box.dataset.flag = code;
  box.textContent = flag(c);
  if (!code) return;
  const img = new Image();
  img.alt = '';
  img.onload = () => { if (box.dataset.flag === code) box.replaceChildren(img); };
  img.src = `flags/${code.toLowerCase()}.png`;
}
const regionNames = new Intl.DisplayNames(['ru'], { type: 'region' });
function countryName(c) {
  const code = isoCountry(c);
  try { const n = code ? regionNames.of(code) : ''; return n && n !== code ? n : ''; } catch (_) { return ''; }
}
// The exit address is shown only in the team's build: a user's screenshot or stream never shows their proxy's IP.
function exitLabel(p) {
  if (isAdmin()) return p.exit_ip || (p.mode === 'own' ? `${p.proxy_host}:${p.proxy_port}` : 'из подписки');
  if (!p.exit_ip) return p.mode === 'own' ? 'свой прокси' : 'из подписки';
  return countryName(p.country) || 'выход проверен';
}
let profilesRequest = 0;
async function loadProfiles(selectId) {
  const request = ++profilesRequest;
  const list = await invoke('list_profiles');
  if (request !== profilesRequest) return;
  profiles = list;
  const nav = $('profiles');
  nav.innerHTML = '';
  for (const p of profiles) {
    const b = document.createElement('button');
    b.className = 'p-item' + (current && current.id === p.id ? ' on' : '');
    b.innerHTML = `<span class="p-flag"></span><span class="p-text"><span class="p-name"></span><span class="p-sub"></span></span>${uiIcon('check', 'profile-mark')}`;
    setFlag(b.querySelector('.p-flag'), p.country);
    textWithTitle(b.querySelector('.p-name'), p.name);
    textWithTitle(b.querySelector('.p-sub'), exitLabel(p));
    b.onclick = () => select(p.id);
    nav.appendChild(b);
  }
  const want = profiles.find(p => p.id === (selectId || current?.id))?.id || profiles[0]?.id;
  if (want) select(want); else { current = null; renderProfile(); }
}
function select(id) {
  current = profiles.find(p => p.id === id) || null;
  document.querySelectorAll('.p-item').forEach((el, i) => el.classList.toggle('on', profiles[i] && current && profiles[i].id === current.id));
  renderProfile();
}
function subscriptionCountry(me) { return isoCountry(me?.proxy?.country) || isoCountry(me?.country); }
function proxyWaitingText(me) {
  const country = isoCountry(me?.waitlist?.country);
  return country ? `Подбираем прокси (${countryName(country) || country})…` : '';
}
function gateNeeded() {
  // own-proxy profiles (development) skip the subscription gate
  if (isAdmin() && current?.mode === 'own') return null;
  if (!accountReady) return 'loading';
  if (!acct.logged_in) return 'login';
  if (!acct.me) return 'error';
  if (!acct.me.active) return 'pay';
  if (!subscriptionCountry(acct.me)) return 'country';
  return null;
}
// ---------- active profile switcher (top of the sidebar): the current profile at a glance, the list in a menu
const pSwitch = $('profileSwitch'), pMenu = $('profileMenu');
const pSwitchWrap = pSwitch.parentElement;
function profileMenu(open, restoreFocus = false) {
  pMenu.hidden = !open;
  pSwitch.setAttribute('aria-expanded', String(open));
  if (open) (pMenu.querySelector('.p-item.on') || pMenu.querySelector('button'))?.focus();
  else if (restoreFocus) pSwitch.focus();
}
pSwitch.onclick = () => profileMenu(pMenu.hidden);
pMenu.addEventListener('click', e => {
  if (e.target.closest('.p-item')) profileMenu(false, true);
});
pSwitchWrap.addEventListener('focusout', e => {
  if (!pMenu.hidden && !pSwitchWrap.contains(e.relatedTarget)) profileMenu(false);
});
document.addEventListener('click', e => { if (!pMenu.hidden && !pSwitchWrap.contains(e.target)) profileMenu(false); });
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || pMenu.hidden || e.defaultPrevented || e.isComposing) return;
  e.preventDefault();
  e.stopPropagation();
  profileMenu(false, true);
});
function renderSwitch() {
  const p = current;
  const country = p?.mode === 'subscription' ? subscriptionCountry(acct.me) || p.country : p?.country;
  if (p) setFlag($('psFlag'), country);
  else { $('psFlag').dataset.flag = ''; $('psFlag').innerHTML = uiIcon('plus'); }
  if (isAdmin() || !p) {
    $('psName').textContent = p ? p.name : 'Нет профиля';
    $('psSub').textContent = p ? (p.exit_ip || (p.mode === 'own' ? 'свой прокси' : 'из подписки')) : 'создай первый';
  } else {
    // The user build shows the country and adds the profile name when there are several profiles.
    $('psName').textContent = isoCountry(country) ? `Прокси · ${isoCountry(country)}` : 'Прокси';
    $('psSub').textContent = profiles.length > 1 ? p.name : '';
  }
  $('psSub').parentElement.hidden = !$('psSub').textContent;
  $('psSub').title = $('psSub').textContent;
  $('psName').title = p ? [p.name, countryName(country)].filter(Boolean).join(' · ') : '';
}

function renderProfile() {
  renderSwitch();
  const gate = gateNeeded();
  renderGate(gate);
  const has = !!current && !gate;
  $('emptyState').hidden = !!current || !!gate;
  $('profileView').hidden = !has;
  $('pActions').hidden = !has;
  let proxy = '';
  if (has) {
    const own = current.mode === 'own';
    const source = own ? 'Свой прокси' : 'Из подписки';
    const code = own ? isoCountry(current.country) : subscriptionCountry(acct.me);
    const location = countryName(code) || code || 'Страна ещё не проверена';
    const address = own && isAdmin() ? `${current.proxy_host}:${current.proxy_port}` : '';
    const exit = isAdmin() ? (profileChecks.get(current.id)?.result?.exit?.ip || current.exit_ip) : '';
    proxy = [source, address, location, exit].filter(Boolean).join(' · ');
  }
  textWithTitle($('pProxy'), proxy);
  renderBrowserAction();
  document.dispatchEvent(new Event('app:profile-changed'));
}
// ---------- account gate: login -> subscription -> country
function renderCountryChoices(container, onChoose, exclude) {
  const list = (acct.me?.countries || []).filter(c => !exclude || isoCountry(c.country) !== exclude);
  container.replaceChildren();
  for (const c of list) {
    const b = document.createElement('button');
    b.className = 'country'; b.disabled = c.free <= 0;
    b.innerHTML = '<b></b><span></span>';
    b.querySelector('b').textContent = countryName(c.country) || c.country;
    b.querySelector('span').textContent = c.free > 0 ? `свободно: ${c.free}` : 'мест нет';
    b.onclick = () => onChoose(c.country);
    container.appendChild(b);
  }
  return list.length;
}
async function chooseCountry(country) {
  await invoke('choose_country', { country });
  forgetSubscriptionChecks();
  renderCheck();
  await refreshAccount();
}
function renderGate(kind) {
  const enterSignin = kind === 'login' && !isAdmin()
    && (!document.body.classList.contains('signin') || $('view-profile').hidden);
  $('gate').hidden = !kind;
  $('gate').dataset.kind = kind || '';
  document.body.classList.toggle('signin', kind === 'login');
  $('gateMsg').hidden = !kind;
  if (!kind) return;
  const acts = $('gateActions'), cs = $('gateCountries');
  const hadFocus = acts.contains(document.activeElement);
  acts.innerHTML = ''; cs.innerHTML = ''; msg('gateMsg', '');
  $('gateText').textContent = '';
  if (kind === 'loading') {
    $('gateTitle').textContent = 'Проверяем сессию…';
    return;
  }
  const btn = (text, primary, fn) => { const b = document.createElement('button'); b.className = 'btn' + (primary ? ' primary' : ''); b.textContent = text; b.onclick = fn; acts.appendChild(b); return b; };
  if (kind === 'login') {
    // the user build (screen 01): a sign-in of its own, the subscription and the country come from the bot
    const own = !isAdmin();
    $('gateTitle').textContent = own ? 'Вход' : 'Прокси не подключён';
    $('gateText').textContent = acct.error || (own ? 'Войди через Telegram — подписка и страна выдаются в боте' : 'После входа можно подключить прокси по подписке.');
    msg('gateMsg', loginNote, loginKind);
    const login = btn('Войти через Telegram', true, startLogin);
    login.innerHTML = `${uiIcon('send')}<span>Войти через Telegram</span>`;
    if (enterSignin) showTab('profile');
    if (enterSignin || (own && hadFocus)) {
      // The native account dialog keeps the page inert until logout closes it.
      const panel = $('accountPanel');
      if (panel?.open) panel.addEventListener('close', () => {
        if (!isAdmin() && gateNeeded() === 'login') acts.querySelector('.primary')?.focus();
      }, { once: true });
      else login.focus();
    }
  } else if (kind === 'error') {
    $('gateTitle').textContent = 'Нет связи с сервером';
    $('gateText').textContent = acct.error || 'Проверь интернет и попробуй ещё раз.';
    btn('Повторить', true, refreshAccount);
  } else if (kind === 'pay') {
    $('gateTitle').textContent = 'Подписка не активна';
    $('gateText').textContent = 'Оплата через Telegram';
    btn('Оформить подписку', true, () => invoke('open_subscribe').catch(e => msg('gateMsg', e, 'err')));
    btn('Я оплатил — обновить', false, refreshAccount);
  } else if (kind === 'country') {
    const waiting = proxyWaitingText(acct.me);
    if (waiting) {
      $('gateTitle').textContent = waiting;
      btn('Обновить', false, refreshAccount);
      return;
    }
    $('gateTitle').textContent = 'Выбери страну прокси';
    const count = renderCountryChoices(cs, async country => {
      msg('gateMsg', 'Выдаю прокси…');
      try { await chooseCountry(country); }
      catch (e) { msg('gateMsg', e, 'err'); }
    });
    if (!count) $('gateText').textContent = 'Свободных мест пока нет. Попробуй позже.';
  }
  if (current) addDiagnosticsLink(acts, current.id);
}
let loginTimer = null, loginStarting = false, loginAttempt = 0;
let loginNote = '', loginKind = '';
function renderLoginNote() {
  const title = $('acct').querySelector('.plan-title');
  textWithTitle(title, loginNote || 'Войти');
  title.classList.toggle('err', loginKind === 'err');
}
function loginStatus(text, kind = '') {
  loginNote = String(text?.message || text);
  loginKind = kind;
  if (!acct.logged_in) renderLoginNote();
  if (gateNeeded() === 'login') msg('gateMsg', loginNote, kind);
  document.dispatchEvent(new Event('app:login-status'));
}
function loginWaiting() { return !acct.logged_in && !!loginTimer && loginKind !== 'err'; }
function cancelLogin() {
  loginAttempt++;
  clearTimeout(loginTimer);
  loginTimer = null;
  loginStatus('');
  loginNote = '';
  if (!acct.logged_in) renderLoginNote();
}
function startLogin() {
  if (!loginStarting) showLoginConsent();
}
async function beginTelegramLogin() {
  if (loginStarting) return;
  loginStarting = true;
  const attempt = ++loginAttempt;
  clearTimeout(loginTimer);
  loginStatus('Открываю Telegram…');
  try {
    const code = await invoke('login_start');
    loginTimer = -1;   // waiting; replaced by the poll timer below
    loginStatus('Жду подтверждения в Telegram…');
    const t0 = Date.now();
    const poll = async () => {
      if (attempt !== loginAttempt) return;
      if (Date.now() - t0 > 10 * 60 * 1000) { loginTimer = null; loginStatus('Время вышло — нажми ещё раз', 'err'); return; }
      try {
        const authorized = await invoke('login_poll', { code });
        if (attempt !== loginAttempt) return;
        if (authorized) await refreshAccount();
        else loginTimer = setTimeout(poll, 2000);
      } catch (e) {
        if (attempt === loginAttempt) loginStatus(e, 'err');
      }
    };
    loginTimer = setTimeout(poll, 2000);
  } catch (e) { loginStatus(e, 'err'); }
  finally { loginStarting = false; }
}
function renderAcct() {
  const box = $('acct');
  const t = box.querySelector('.plan-title'), sub = box.querySelector('.plan-sub');
  logoutRow.hidden = !acct.logged_in;
  sub.replaceChildren();
  box.classList.remove('live');   // set again below only for a live subscription of a signed-in account
  box.title = '';
  renderAvatar(acct.logged_in ? acct.me : null);
  if (!acct.logged_in) {
    renderLoginNote();
    sub.textContent = 'через Telegram';
    return;
  }
  loginNote = loginKind = '';
  t.removeAttribute('title');
  t.classList.remove('err');
  const m = acct.me;
  box.classList.toggle('live', !!m?.active);
  if (!m) { t.textContent = 'Аккаунт'; sub.textContent = 'нет связи с сервером'; return; }
  // the Telegram name (or «Подписка»), the end date in words under it; an active subscription is the ring around the picture
  const name = (m.name || '').trim();
  const grace = m.plan?.grace;
  const status = grace ? 'Продли подписку' : m.active ? 'Подписка активна' : 'Подписка не активна';
  t.innerHTML = '<span class="plan-name"></span>';
  t.querySelector('.plan-name').textContent = name || 'Подписка';
  box.title = [m.username ? '@' + m.username : '', status].filter(Boolean).join(' · ');
  if (m.active && !grace) {
    const end = Number.isFinite(m.until) && m.until > 0 ? new Date(m.until * 1000) : null;
    const date = end && !isNaN(end) ? end.toLocaleDateString('ru-RU') : '';   // 27.12.2026
    sub.textContent = date ? 'до ' + date : '';
  } else {
    sub.textContent = status;
  }
}
// The account picture: the Telegram photo (fetched once per version and kept in localStorage, a few KB), else the
// first letter of the name, else the person icon.
const AVATAR_KEY = 'accountAvatar';
let avatarRequest = 0;
function renderAvatar(m) {
  const icon = $('acct').querySelector('.plan-icon');
  const show = url => {
    if (url) {
      const img = new Image(); img.alt = '';
      img.onerror = () => { localStorage.removeItem(AVATAR_KEY); show(null); };   // a broken photo: the letter, and forget it
      img.src = url; icon.replaceChildren(img); icon.classList.add('photo');
    } else {
      icon.classList.remove('photo');
      const letter = (m?.name || '').trim().match(/\p{L}|\p{N}/u)?.[0];
      if (letter) icon.textContent = letter.toUpperCase(); else icon.innerHTML = uiIcon('circle-user-round');
    }
    icon.dispatchEvent(new Event('app:account-avatar'));
  };
  // signed out, or the server says there is no photo: forget it; no answer from the server: keep it for next time
  const request = ++avatarRequest;   // any answer still on its way belongs to an older state now
  if (!acct.logged_in || (m && !m.avatar)) localStorage.removeItem(AVATAR_KEY);
  if (!m || !m.avatar) return show(null);
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(AVATAR_KEY)); } catch (_) { }
  if (saved && saved.tg === m.tg_id && saved.ver === m.avatar) return show(saved.url);
  show(null);
  invoke('account_avatar').then(url => {
    if (request !== avatarRequest || !acct.logged_in || acct.me?.tg_id !== m.tg_id) return;
    if (url) { try { localStorage.setItem(AVATAR_KEY, JSON.stringify({ tg: m.tg_id, ver: m.avatar, url })); } catch (_) { } }
    show(url);
  }).catch(() => {});
}
let accountRequest = 0;
function subscriptionIdentity({ logged_in, me }) {
  return JSON.stringify([logged_in, me?.tg_id, me?.active, subscriptionCountry(me), me?.proxy?.exit_ip ?? me?.exit_ip, me?.proxy?.kind]);
}
function forgetSubscriptionChecks() {
  for (const p of profiles) if (p.mode === 'subscription') profileChecks.delete(p.id);
}
async function refreshAccount() {
  const request = ++accountRequest;
  let state;
  try { state = await invoke('account_status'); }
  catch (e) {
    // Transient IPC failure must not log out an already authenticated session or stop periodic recovery.
    state = acct.logged_in
      ? { ...acct, error: String(e) }
      : { logged_in: false, me: null, error: String(e) };
  }
  // A fast reply must not show sign-in before we know the edition and the selected profile.
  if (!accountReady) await profileReady;
  if (request !== accountRequest) return;
  applyAccount(state);
}
function applyAccount(state) {
  const changed = subscriptionIdentity(state) !== subscriptionIdentity(acct);
  acct = state;
  accountReady = true;
  if (changed) {
    forgetSubscriptionChecks();
    // Invalidate pending checks and launches before renderProfile starts work for the new account.
    document.dispatchEvent(new Event('app:account-reset'));
  }
  renderAcct();
  renderProfile();
  document.dispatchEvent(new Event('app:account-changed'));
  maybeOpenRulesMemo();
}

async function logoutAccount() {
  await invoke('logout');
  ++accountRequest;
  applyAccount({ logged_in: false, me: null, server: acct.server });
}

function msg(id, text, kind) { const m = $(id); m.textContent = text || ''; m.className = 'msg' + (kind ? ' ' + kind : ''); }
function textWithTitle(el, text) {
  if (el.textContent !== text) el.textContent = text;
  if (el.title !== text) el.title = text;
}

// ---------- diagnostics
const diagRun = $('diagRun'), diagCopy = $('diagCopy'), diagResults = $('diagResults');
const diagStates = { ok: 'В порядке', fail: 'Ошибка', skip: 'Пропущено', info: 'Сведения' };
let diagProfileId, diagReport = '', diagRequest = 0;

document.addEventListener('app:profile-changed', () => {
  $('diagProfile').textContent = current ? `Профиль «${current.name}»` : 'Сначала создай или выбери профиль.';
  if (diagProfileId === current?.id) return;
  diagProfileId = current?.id;
  diagRequest++;
  diagRun.disabled = !current;
  diagCopy.disabled = true;
  diagReport = '';
  diagResults.replaceChildren();
  msg('diagMessage', '');
});

diagRun.onclick = async () => {
  if (!current) return;
  const request = ++diagRequest;
  diagRun.disabled = diagCopy.disabled = true;
  diagReport = '';
  diagResults.replaceChildren();
  msg('diagMessage', 'Проверяю…');
  try {
    const { steps, report } = await invoke('diagnose', { id: current.id });
    if (request !== diagRequest) return;
    for (const step of steps) {
      const row = document.createElement('div');
      row.className = 's-row';
      row.innerHTML = '<div><div class="s-title"></div><div class="s-sub"></div><div class="diag-next s-sub"></div></div><span class="diag-state chip"></span>';
      row.querySelector('.s-title').textContent = step.title;
      row.querySelector('.s-sub').textContent = step.detail;
      row.querySelector('.diag-next').textContent = step.next;
      const state = row.querySelector('.diag-state');
      state.textContent = diagStates[step.state];
      state.classList.add(step.state);
      diagResults.appendChild(row);
    }
    diagReport = report;
    diagCopy.disabled = !diagReport;
    msg('diagMessage', '');
  } catch {
    if (request === diagRequest) msg('diagMessage', 'Не удалось запустить диагностику. Повтори проверку.', 'err');
  } finally {
    if (request === diagRequest) diagRun.disabled = false;
  }
};

diagCopy.onclick = async () => {
  if (!diagReport) return;
  const request = diagRequest;
  try {
    await navigator.clipboard.writeText(diagReport);
    if (request === diagRequest) msg('diagMessage', 'Отчёт скопирован.', 'ok');
  } catch {
    if (request === diagRequest) msg('diagMessage', 'Не удалось скопировать отчёт. Попробуй ещё раз.', 'err');
  }
};

// The user build has no diagnostics page: the same link opens «Написать в поддержку» with the report instead.
function addDiagnosticsLink(note, id) {
  if (!id) return;
  const link = document.createElement('button');
  link.type = 'button';
  link.className = 'diag-link';
  link.textContent = isAdmin() ? 'Открыть диагностику' : 'Написать в поддержку';
  link.onclick = () => {
    if (id !== current?.id && profiles.some(profile => profile.id === id)) select(id);
    if (!isAdmin()) { openSupport(id); return; }
    showTab('settings');
    $('diagnostics').scrollIntoView({ block: 'start' });
    diagRun.focus();
  };
  note.append(' ', link);
}

// ---------- support (the report from diagnostics.rs: versions and fixed codes only)
let supportText = '', supportRequest = 0;
async function openSupport(id) {
  const request = ++supportRequest;
  supportText = '';
  $('supportReport').value = 'Собираю отчёт…';
  $('supportGo').disabled = true;
  msg('supportMsg', '');
  $('supportModal').hidden = false;
  try {
    const r = await invoke('support_report', { id: id || current?.id || null });
    if (request !== supportRequest) return;
    supportText = r.report;
    $('supportReport').value = supportText;
    $('supportGo').disabled = false;
  } catch (e) {
    if (request !== supportRequest) return;
    $('supportReport').value = '';
    msg('supportMsg', 'Не удалось собрать отчёт. Всё равно напиши нам, просто опиши проблему.', 'err');
    $('supportGo').disabled = false;
  }
}
$('supportOpen').onclick = () => openSupport(current?.id);
if ($('sideSupport')) $('sideSupport').onclick = () => openSupport(current?.id);
$('supportClose').onclick = () => { supportRequest++; $('supportModal').hidden = true; };
$('supportGo').onclick = async () => {
  const request = supportRequest, report = supportText;
  let copied = false;
  if (report) {
    try { await navigator.clipboard.writeText(report); copied = true; } catch (_) { }
    if (request !== supportRequest) return;
  }
  try {
    await invoke('open_support_chat');
    if (request !== supportRequest) return;
    if (copied) msg('supportMsg', `Отчёт скопирован, чат с ботом открыт. Вставь отчёт туда (${shortcut('V')}).`, 'ok');
    else if (report) msg('supportMsg', 'Чат с ботом открыт, но скопировать отчёт не получилось: выдели текст выше и скопируй вручную.', 'err');
    else msg('supportMsg', 'Чат с ботом открыт.', 'ok');
  } catch (e) {
    if (request !== supportRequest) return;
    msg('supportMsg', 'Не открылся Telegram: ' + launchErrorMessage(e) + (copied ? '. Отчёт скопирован.' : ''), 'err');
  }
};

function launchErrorMessage(error) { return error?.message || String(error); }
// A launch error is one bar at the top of the chat, with the fix next to it, not a stray line among the messages.
function showChatAlert(log, error) {
  let bar = log.querySelector(':scope > .chat-alert');
  if (!bar) {
    bar = document.createElement('div');
    bar.className = 'chat-alert';
    bar.setAttribute('role', 'alert');
    log.prepend(bar);
  }
  bar.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#i-triangle-alert"/></svg><span class="chat-alert-text"></span>';
  bar.querySelector('.chat-alert-text').textContent = launchErrorMessage(error);
  if (error?.code === 'telegram_sign_in_required') {
    const login = document.createElement('button');
    login.type = 'button';
    login.className = 'diag-link';
    login.textContent = 'Войти через Telegram';
    login.onclick = () => { bar.remove(); startLogin(); };
    bar.append(login);
  } else addDiagnosticsLink(bar, error?.profile_id);
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'chat-alert-x';
  close.title = 'Скрыть';
  close.setAttribute('aria-label', 'Скрыть ошибку');
  close.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#i-x"/></svg>';
  close.onclick = () => bar.remove();
  bar.append(close);
  log.scrollTop = 0;
  return bar;
}
function clearChatAlert(log) { log.querySelector(':scope > .chat-alert')?.remove(); }
function browserError(error) {
  msg('pMsg', launchErrorMessage(error), 'err');
  addDiagnosticsLink($('pMsg'), error?.profile_id);
}

// new profile dialog
const profileName = $('fName');
let profileFormRevision = 0;
function validateProfileName(requireName = false) {
  // Count the same visible characters as the profile store.
  const name = profileName.value.replace(/[\p{Cc}\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/gu, '').trim().replace(/\s+/g, ' ');
  const error = requireName && !name ? 'Введи название профиля.' : Array.from(name).length > 40 ? 'Название — до 40 символов.' : '';
  profileName.setAttribute('aria-invalid', String(!!error));
  msg('fMsg', error, error ? 'err' : '');
  return !error;
}
function openModal() {
  profileFormRevision++;
  $('fSave').disabled = false;
  $('devBox').hidden = !isAdmin() || localStorage.getItem('dev') !== '1';
  profileName.value = '';
  $('fProxy').value = '';
  validateProfileName();
  $('modal').hidden = false;
}
$('newProfile').onclick = () => {
  if (!pMenu.hidden) profileMenu(false, true);
  openModal();
};
$('emptyNew').onclick = openModal;
$('fCancel').onclick = () => { profileFormRevision++; $('modal').hidden = true; };
profileName.oninput = () => validateProfileName();
$('profileForm').onsubmit = async event => {
  event.preventDefault();
  if ($('fSave').disabled) return; // a double click must not create two profiles
  if (!validateProfileName(true)) { profileName.focus(); return; }
  const revision = profileFormRevision;
  $('fSave').disabled = true;
  try {
    const p = await invoke('add_profile', { name: profileName.value, proxy: $('fProxy').value.trim() || null });
    const active = revision === profileFormRevision;
    if (active) $('modal').hidden = true;
    await loadProfiles(active ? p.id : undefined);
    if (active && current?.id === p.id) runCheck();
  } catch (e) {
    if (revision === profileFormRevision) msg('fMsg', e, 'err');
  } finally {
    if (revision === profileFormRevision) $('fSave').disabled = false;
  }
};

// The palette uses a native dialog. These overlays share Escape, Tab, and backdrop handling.
const DIALOGS = [['tourModal', 'tourSkip'], ['supportModal', 'supportClose'], ['whatsNew', 'newsClose'], ['rulesMemo', 'rulesClose'],
  ['modal', 'fCancel'], ['appsPicker', 'appsPickerClose'], ['linksHelp', 'linksHelpClose'], ['checksSheet', 'checksClose'], ['programCard', 'programCardClose'],
  ['cageConfirm', 'cageConfirmNo'], ['cageRemoveConfirm', 'cageRemoveNo']];
const openOverlay = () => DIALOGS.find(([id]) => !$(id).hidden);
const RULES_SEEN = 'rulesMemoSeen';
function openRulesMemo() {
  $('rulesMemo').hidden = false;
  $('rulesBody').scrollTop = 0;
  if (acct.logged_in) localStorage.setItem(RULES_SEEN, '1');
}
function maybeOpenRulesMemo() {
  if (!acct.logged_in || localStorage.getItem(RULES_SEEN)) return;
  if (!$('rulesMemo').hidden) localStorage.setItem(RULES_SEEN, '1');
  else if (!openOverlay() && !document.querySelector('dialog:modal')) openRulesMemo();
}
document.querySelectorAll('[data-rules-open]').forEach(button => button.onclick = openRulesMemo);
$('rulesClose').onclick = () => { $('rulesMemo').hidden = true; };
$('commandPalette').addEventListener('close', maybeOpenRulesMemo);

document.addEventListener('keydown', event => {
  const tab = event.key === 'Tab' && !event.altKey && !event.ctrlKey && !event.metaKey;
  if ((!tab && event.key !== 'Escape') || event.defaultPrevented || event.isComposing) return;
  const open = openOverlay();
  if (!open) return;
  if (!tab) {
    event.preventDefault();
    event.stopPropagation();
    $(open[1]).click();
    return;
  }
  const controls = [...$(open[0]).querySelectorAll('button, input, select, textarea, summary, a[href], [tabindex]')]
    .filter(el => !el.matches(':disabled') && (el.tabIndex >= 0 || el.matches('summary'))
      && el.getClientRects().length && !el.closest('details:not([open]) > :not(summary)'));
  const from = event.shiftKey ? controls.at(0) : controls.at(-1);
  if (document.activeElement === from || !controls.includes(document.activeElement)) {
    event.preventDefault();
    (event.shiftKey ? controls.at(-1) : controls.at(0))?.focus();
  }
}, true);
for (const [id, close] of DIALOGS) $(id).addEventListener('click', event => { if (event.target === $(id)) $(close).click(); });
// While a dialog is open the page behind it is inert (no Tab into it, no clicks), focus moves into the dialog,
// and on close it returns to what had it before.
let dialogOpener = null;
const dialogObserver = new MutationObserver(() => {
  const open = openOverlay();
  const page = document.querySelector('.app');
  if (open && !page.inert) {
    dialogOpener = document.activeElement;
    page.inert = true;
    const box = $(open[0]);
    if (!box.contains(document.activeElement)) {
      const first = box.querySelector('[data-dialog-focus], input:not([type=hidden], :disabled), textarea:not([readonly], :disabled), button.primary:not(:disabled)');
      (first || $(open[1])).focus();
    }
  } else if (!open && page.inert) {
    page.inert = false;
    if (dialogOpener && document.contains(dialogOpener)) dialogOpener.focus();
    dialogOpener = null;
    maybeOpenRulesMemo();
  }
});
for (const [id] of DIALOGS) dialogObserver.observe($(id), { attributes: true, attributeFilter: ['hidden'] });
// the one-screen home has no profile header: the team's build deletes a profile from Settings (admin-14, VM run)
$('profileDelete').onclick = () => $('pDelete').click();
$('pDelete').onclick = async () => {
  if (!current || !confirm(`Удалить профиль «${current.name}» вместе с его куками и историей?`)) return;
  const id = current.id;
  try { await invoke('delete_profile', { id }); }
  catch (e) { msg('pMsg', 'Не получилось удалить профиль: ' + launchErrorMessage(e), 'err'); return; }
  browserOutcomes.delete(id);
  profileChecks.delete(id);
  current = null;
  loadProfiles();
};

// ---------- browser
if (isMac) {
  textWithTitle($('installText'), 'Не установлен · Camoufox входит в DMG');
  $('installBtn').textContent = 'Установить';
}
async function refreshBrowser() {
  const s = await invoke('browser_status');
  browserReady = s.installed;
  if (browserReady) {
    $('browserInfo').textContent = `Camoufox ${s.version}`;
    $('installBar').hidden = true;
  }
  renderProfile();
}
$('installBtn').onclick = async () => {
  $('installBtn').disabled = true;
  $('installText').classList.remove('err');
  textWithTitle($('installText'), isMac ? 'Подготовка к установке…' : 'Подготовка к скачиванию…');
  $('installBar').querySelector('i').style.width = '';
  $('installBar').hidden = false;
  try { await invoke('install_browser', { id: current?.id || null }); await refreshBrowser(); msg('pMsg', 'Браузер готов', 'ok'); }
  catch (e) {
    $('installBar').hidden = true;
    const operation = isMac ? 'установить' : 'скачать';
    const text = `Не удалось ${operation} браузер. ${launchErrorMessage(e)}`;
    textWithTitle($('installText'), text);
    $('installText').classList.add('err');
    document.dispatchEvent(new CustomEvent('app:browser-error', { detail: text }));
  }
  finally { $('installBtn').disabled = false; }
};
listen('browser-progress', ({ payload: p }) => {
  const mb = n => (n / 1048576).toFixed(0);
  if (p.stage === 'download') {
    textWithTitle($('installText'), `Скачиваю ${mb(p.got)} из ${mb(p.total)} МБ`);
    $('installBar').querySelector('i').style.width = p.total ? (100 * p.got / p.total).toFixed(1) + '%' : '5%';
  } else if (p.stage === 'verify') textWithTitle($('installText'), 'Проверяю контрольную сумму…');
  else if (p.stage === 'unpack') textWithTitle($('installText'), 'Распаковываю…');
});
listen('browser-ready', () => refreshBrowser()); // the full installer's browser finished unpacking at start
function renderBrowserAction() {
  const hasAccess = !!current && !gateNeeded();
  const opening = openingBrowserFor !== null;
  const progress = openingBrowserFor === current?.id
    ? 'Проверяю прокси и открываю браузер…'
    : 'Браузер открывается в другом профиле';
  const button = $('pOpen');
  $('installBtn').hidden = $('installText').hidden = browserReady;
  $('browserInfo').hidden = !browserReady;
  button.hidden = !browserReady;
  button.disabled = !hasAccess || !browserReady || opening;
  button.title = opening ? progress : '';
  const outcome = hasAccess && (opening ? { text: progress } : browserOutcomes.get(current.id));
  if (outcome?.kind === 'err') browserError(outcome.error);
  else msg('pMsg', outcome?.text, outcome?.kind);
}
$('pOpen').onclick = async () => {
  if (!current || gateNeeded() || openingBrowserFor !== null || !browserReady) return;
  const id = current.id;
  openingBrowserFor = id;
  renderBrowserAction();
  try {
    if (isWindows && !await window.connectPrograms.protect('browser', id)) return;
    if (current?.id !== id || gateNeeded()) return;
    const where = await invoke('open_browser', { id });
    browserOutcomes.set(id, { text: `Браузер открыт · ${where}`, kind: 'ok' });
  } catch (e) {
    browserOutcomes.set(id, { error: e, kind: 'err' });
    document.dispatchEvent(new CustomEvent('app:browser-error', { detail: e }));
  } finally {
    openingBrowserFor = null;
    renderBrowserAction();
  }
};

// ---------- check
const profileChecks = new Map();
const protectionButton = $('windowProtection');
const protectionLabels = {
  disconnected: 'Не подключено', protected: 'Защищено', leak: 'Утечка', reconnecting: 'Переподключение…',
};
function renderProtection(status) {
  protectionButton.dataset.state = status;
  protectionButton.querySelector('span').textContent = protectionLabels[status] || protectionLabels.disconnected;
}
let protectionRevision = 0;
listen('protection:status', ({ payload }) => {
  protectionRevision++;
  renderProtection(payload);
}).then(async () => {
  const revision = protectionRevision;
  const status = await invoke('protection_status');
  if (status && revision === protectionRevision) renderProtection(status);
}).catch(() => {});
protectionButton.onclick = () => {
  showTab('check');
  $('checkStatus').focus();
};

let protectionVerdict;
let protectionPublish = Promise.resolve();
function publishProtection(result) {
  const verdict = current && !gateNeeded() && result?.exit?.ip && result.direct_ip
    ? (result.hidden ? 'protected' : 'leak') : 'disconnected';
  const revision = verdict === 'disconnected' ? null : result.revision;
  const signature = `${current?.id || ''}:${verdict}:${revision}`;
  if (signature === protectionVerdict) return;
  protectionVerdict = signature;
  protectionPublish = protectionPublish.then(() => invoke('protection_update', { verdict, revision })).catch(() => {});
}

function hasWorkingProfile() {
  if (!current || gateNeeded()) return false;
  const check = profileChecks.get(current.id);
  return check ? !!check.done : !!current.exit_ip;
}
const checkTime = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'short', timeStyle: 'short' });
$('runCheck').onclick = event => runCheck(event.isTrusted);
document.addEventListener('app:profile-changed', renderCheck);

function describeCheck(profile, check) {
  if (check?.error) return { title: 'Не удалось проверить прокси', note: check.error, icon: 'triangle-alert', state: 'err' };
  if (check?.result) {
    if (!check.result.direct_ip) {
      return { title: 'Выход через прокси работает', note: check.result.direct_checked ? 'Прямой IP не определён' : '', icon: 'info' };
    }
    return check.result.hidden
      ? { title: 'Твой адрес скрыт', icon: 'shield-check', state: 'ok' }
      : { title: 'Выход совпадает с твоим адресом', icon: 'triangle-alert', state: 'err' };
  }
  const title = !profile ? 'Нет профиля для проверки' : profile.exit_ip ? 'Выход ранее определён' : 'Проверка ещё не запускалась';
  return { title, icon: 'info' };
}
function renderCheck() {
  const check = profileChecks.get(current?.id);
  publishProtection(check?.result);
  const verdict = describeCheck(current, check);
  const time = check?.at ? checkTime.format(check.at) : '';
  const last = [verdict.title, time].filter(Boolean).join(' · ');
  const blocked = !!current && !!gateNeeded();
  const exit = check?.result?.exit?.ip || current?.exit_ip;
  textWithTitle($('appsExitStatus'), isAdmin() && !blocked && (time || exit)
    ? [last, exit && `IP выхода ${exit}`].filter(Boolean).join(' · ')
    : '');
  let summary = verdict;
  let note = [verdict.note, time].filter(Boolean).join(' · ');
  if (blocked) {
    summary = { title: 'Прокси не подключён', icon: 'info' };
    note = time ? last : 'Подключи прокси в профиле.';
  } else if (check?.pending) {
    summary = { title: 'Проверяю…', icon: 'refresh-cw' };
    note = time ? last : '';
  }
  $('checkSummary').dataset.state = summary.state || '';
  $('checkSummary').querySelector('use').setAttribute('href', `#i-${summary.icon}`);
  textWithTitle($('checkStatus'), summary.title);
  textWithTitle($('checkNote'), note);
  const reason = !current ? 'Сначала создай профиль' : blocked ? 'Сначала подключи прокси' : check?.pending ? 'Проверка уже идёт' : '';
  $('runCheck').disabled = !!reason;
  $('runCheck').title = reason;

  const details = $('checkDetails');
  const result = check?.result, g = result?.exit;
  details.hidden = !isAdmin() || !g;
  details.replaceChildren();
  if (details.hidden) return;
  const rows = [
    ['IP выхода', g.ip, true],
    ['Страна, город', [countryName(g.country) || g.country, g.city].filter(Boolean).join(', ') || '—'],
    ['Часовой пояс', g.timezone || '—'],
  ];
  if (result.direct_checked) rows.push(['Твой прямой IP', result.direct_ip || 'не определён', !!result.direct_ip, !!result.direct_ip]);
  for (const [label, value, mono, secret] of rows) {
    const row = document.createElement('div');
    row.className = 's-row';
    const term = document.createElement('dt');
    term.textContent = label;
    const description = document.createElement('dd');
    description.textContent = value;
    if (mono) description.className = 'mono';
    // the person's real address: hidden until «Показать», so a screenshot of the screen never carries it
    if (secret) {
      description.textContent = '';
      const show = document.createElement('button');
      show.type = 'button';
      show.className = 'quiet-link check-reveal';
      show.textContent = 'Показать';
      show.onclick = () => { description.textContent = value; };
      description.append(show);
    }
    row.append(term, description);
    details.append(row);
  }
}

async function runCheck(compareDirect = false) {
  if (!current || gateNeeded()) return;
  const id = current.id;
  const previous = profileChecks.get(id);
  // A launch must wait for an in-flight startup check of the same profile.
  if (previous?.pending) return previous.finished;
  const check = { ...previous, pending: true };
  let finish;
  check.finished = new Promise(resolve => { finish = resolve; });
  profileChecks.set(id, check);
  renderCheck();
  document.dispatchEvent(new Event('app:profile-check'));
  const started = performance.now();
  try {
    const r = await invoke('check_profile', { id, compareDirect });
    if (profileChecks.get(id) !== check) return;
    check.ms = Math.round(performance.now() - started);
    check.done = !!r.exit.ip;
    check.result = r;
    check.error = '';
    loadProfiles().catch(() => {});
  } catch (e) {
    check.done = false;
    check.error = launchErrorMessage(e);
    check.code = e?.code;
    check.result = null;
  } finally {
    finish();
    if (profileChecks.get(id) === check) {
      check.at = new Date();
      check.pending = false;
      if (current?.id === id) renderCheck();
      document.dispatchEvent(new Event('app:profile-check'));
    }
  }
}

if (isWindows) {
  const autostart = $('autostart');
  $('autostartRow').hidden = false;
  let revision = 0, saving = false;
  async function refreshAutostart() {
    if (saving) return;
    const request = ++revision;
    try {
      const enabled = await invoke('autostart_status');
      if (request !== revision) return;
      autostart.checked = enabled;
      autostart.disabled = false;
      msg('autostartMsg', '');
    } catch (e) {
      if (request === revision) msg('autostartMsg', e?.message || String(e), 'err');
    }
  }
  window.addEventListener('app:autostart-changed', refreshAutostart);
  document.addEventListener('app:tab-changed', e => {
    if (e.detail === 'settings') refreshAutostart();
  });
  refreshAutostart();
  autostart.onchange = async () => {
    const enabled = autostart.checked;
    ++revision;
    saving = autostart.disabled = true;
    msg('autostartMsg', '');
    try { await invoke('autostart_set', { enabled }); }
    catch (e) {
      autostart.checked = !enabled;
      msg('autostartMsg', e?.message || String(e), 'err');
      return;
    } finally { saving = autostart.disabled = false; }
    window.dispatchEvent(new CustomEvent('app:autostart-changed', { detail: { autostart: enabled } }));
  };
}

const logoutBtn = $('logoutBtn');
const logoutRow = logoutBtn.closest('.s-row');
logoutRow.hidden = true;
logoutBtn.onclick = async () => {
  msg('logoutMsg', '');
  try { await logoutAccount(); }
  catch (e) { msg('logoutMsg', 'Не получилось выйти: ' + launchErrorMessage(e), 'err'); }
};

function applyDev(v) {
  localStorage.setItem('dev', v);
  document.querySelectorAll('#devMode button').forEach(b => {
    const selected = b.dataset.v === v;
    b.classList.toggle('on', selected);
    b.setAttribute('aria-pressed', String(selected));
  });
}
document.querySelectorAll('#devMode button').forEach(b => b.onclick = () => applyDev(b.dataset.v));
applyDev(localStorage.getItem('dev') || '0');

// debug builds only (self-test screenshots): "tab[:light|dark][:mask]"; mask hides IP addresses for docs
listen('dev-tab', ({ payload }) => {
  const [tab, theme, mask] = String(payload).split(':');
  if (theme) applyTheme(theme);
  if (tab === 'news') { showTab('settings'); $('whatsNew').hidden = false; } else if (tab === 'support') { showTab('settings'); openSupport(current?.id); } else showTab(tab);
  if (mask) {
    const hide = () => { const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n;
      while ((n = w.nextNode())) { const t = n.nodeValue.replace(/\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b/g, '•••.•••.•••.•••'); if (t !== n.nodeValue) n.nodeValue = t; } };
    hide(); setInterval(hide, 200);
  }
});

// ---------- version and «Что нового» (CHANGELOG.md, compiled into the app)
function renderChangelog(md) {
  const esc = s => s.replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  const parts = md.split(/^## /m).slice(1);          // one part per version
  return parts.map(p => {
    const [head, ...rest] = p.split(/\r?\n/);
    // "- item" lines are bullets, "**Group**" a subheading, any other line a short paragraph
    const inline = s => esc(s).replace(/`([^`]+)`|\*\*((?:`[^`]+`|[^*`])+)\*\*/g, (_, code, bold) =>
      code ? `<code>${code}</code>` : `<strong>${bold.replace(/`([^`]+)`/g, '<code>$1</code>')}</strong>`);
    let html = '', items = [];
    const flush = () => { if (items.length) html += `<ul>${items.join('')}</ul>`; items = []; };
    for (const l of rest.map(x => x.trim()).filter(Boolean)) {
      if (l.startsWith('- ')) { items.push(`<li>${inline(l.slice(2))}</li>`); continue; }
      flush();
      const g = /^\*\*(.+)\*\*$/.exec(l);
      html += g ? `<h4>${inline(g[1])}</h4>` : `<p>${inline(l)}</p>`;
    }
    flush();
    return `<section><h3>${esc(head)}</h3>${html}</section>`;
  }).join('');
}
async function initVersion() {
  let info;
  try { info = await invoke('app_info'); } catch (_) { return; }
  setEdition(info.edition);
  $('appVer').textContent = 'v' + info.version;
  if (isAdmin()) $('appVer').insertAdjacentHTML('beforeend', '<span class="edition-badge">admin</span>');
  $('verInfo').textContent = info.version;
  $('newsVer').textContent = 'v' + info.version;
  $('newsBody').innerHTML = renderChangelog(info.changelog);
  const seen = localStorage.getItem('seenVersion');
  if (seen && seen !== info.version) $('whatsNew').hidden = false;   // just updated: show what changed
  localStorage.setItem('seenVersion', info.version);
}
$('whatsNewBtn').onclick = () => { $('whatsNew').hidden = false; };

// ---------- auto-update (updater.rs): the strip above the tabs and the «Обновления» row in settings
const UPDATE_IDLE = isWindows ? 'Ставятся при запуске или выходе через трей.' : 'Ставятся при запуске или выходе из приложения.';
function renderUpdate(s) {
  let line = UPDATE_IDLE, strip = '', ready = false;
  if (s.state === 'checking') line = 'Проверяю…';
  else if (s.state === 'up_to_date') line = 'Стоит последняя версия.';
  else if (s.state === 'failed') line = 'Не обновилось: ' + String(s.message || '').replace(/^./, c => c.toLowerCase()).replace(/\.$/, '') + '.';
  else if (s.state === 'downloading') line = strip = `Скачиваю версию ${s.version}` + (s.percent == null ? '…' : ` — ${s.percent}%`);
  else if (s.state === 'ready') {
    strip = `Версия ${s.version} скачана`;
    line = strip + (isWindows ? ' и установится после выхода через трей.' : ' и установится после выхода из приложения.');
    ready = true;
  }
  else if (s.state === 'installing') line = strip = `Устанавливаю версию ${s.version}. Приложение закроется и откроется снова.`;
  $('updateInfo').textContent = line;
  textWithTitle($('updateText'), strip);
  $('updateStrip').hidden = !strip;
  $('updateNow').hidden = $('updateInstall').hidden = !ready;
  $('updateCheck').disabled = ['checking', 'downloading', 'installing'].includes(s.state);
}
async function installUpdate() {
  try { await invoke('update_install'); } catch (e) { renderUpdate({ state: 'failed', message: String(e).replace(/\.$/, '') }); }
}
$('updateNow').onclick = installUpdate;
$('updateInstall').onclick = installUpdate;
$('updateCheck').onclick = async () => {
  renderUpdate({ state: 'checking' });
  try { renderUpdate(await invoke('update_check')); } catch (e) { renderUpdate({ state: 'failed', message: String(e) }); }
};
listen('update:status', ({ payload }) => renderUpdate(payload));
invoke('update_status').then(renderUpdate).catch(() => {});
$('newsClose').onclick = () => { $('whatsNew').hidden = true; };

// ---------- start
const versionReady = initVersion();
// the team's build added its packed wallpapers and proxy profiles (admin_extras.rs): show them right away
listen('app:extras-added', () => location.reload()).catch(() => {});
// Background subscription expiry in Rust disables relays and Claude route: refresh UI and profile checks (#200).
listen('account:expired', () => {
  forgetSubscriptionChecks();
  document.dispatchEvent(new Event('app:account-reset'));
  refreshAccount();
}).catch(() => {});
// «Графит» (direction A, 10.12) is the main theme now. Everyone moves to it once, then their choice stays.
if (!localStorage.getItem('themeGraphiteDefault')) {
  localStorage.setItem('themeGraphiteDefault', '1');
  localStorage.setItem('theme', 'graphite');
}
applyTheme(localStorage.getItem('theme') || 'graphite');
renderGate(gateNeeded());
const profileReady = Promise.allSettled([versionReady, loadProfiles()]);
refreshBrowser().catch(() => {});
refreshAccount();
setInterval(() => { if (acct.logged_in || acct.error) refreshAccount(); }, 5 * 60 * 1000);
// Fast auto-recovery after laptop sleep/wake, network switch, or a transient server blip.
let lastWakeTick = Date.now();
setInterval(() => {
  const nowMs = Date.now();
  const woke = nowMs - lastWakeTick > 30_000;
  lastWakeTick = nowMs;
  if (woke && (acct.logged_in || acct.error)) {
    refreshAccount();
  } else if (acct.logged_in && acct.error) {
    refreshAccount();
  }
}, 12_000);
window.addEventListener('online', () => {
  if (acct.logged_in || acct.error) refreshAccount();
});
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && acct.logged_in && acct.error) refreshAccount();
});
