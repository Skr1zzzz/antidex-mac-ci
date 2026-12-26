// «Прокси», the home screen: is everything fine (flag, country, exit IP, subscription), one click to the Antidex
// browser and a quick leak check. The same line goes to the tray, and the tray's actions land here.
(() => {
  const dateFormat = new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric' });
  let protection = 'disconnected';
  let fromTray = null;

  const GATE = { login: 'Войди через Telegram', pay: 'Нужна активная подписка', country: 'Выбери страну прокси', error: 'Нет связи с сервером' };

  function facts() {
    const gate = gateNeeded();
    const p = current;
    const code = !p || gate ? '' : p.mode === 'own' ? isoCountry(p.country) : subscriptionCountry(acct.me);
    const check = p ? profileChecks.get(p.id) : null;
    // the exit address only in the team's build: a user's screenshot, the tray and its notices never show the proxy's IP
    const ip = isAdmin() ? check?.result?.exit?.ip || p?.exit_ip || '' : '';
    const until = acct.me?.until > 0 ? new Date(acct.me.until * 1000) : null;
    const plan = until && Number.isFinite(until.getTime()) ? `подписка до ${dateFormat.format(until)}` : '';
    return { gate, p, code, country: code && (countryName(code) || code), ip, plan, check };
  }

  // one verdict for the card, the sidebar dot and the tray
  function verdict() {
    const f = facts();
    if (f.gate) {
      const waiting = f.gate === 'country' && proxyWaitingText(acct.me);
      return { state: 'off', title: 'Прокси не подключён', sub: waiting || GATE[f.gate] || 'Настрой прокси', f };
    }
    if (!f.p) return { state: 'off', title: 'Нет профиля', sub: 'Создай профиль прокси', f };
    if (f.check?.pending) return { state: 'wait', title: 'Проверяю прокси…', sub: [f.country, f.ip].filter(Boolean).join(' · '), f };
    if (f.check?.error) return { state: 'warn', title: 'Прокси не отвечает', sub: f.check.error, f };
    if (protection === 'leak') return { state: 'warn', title: 'Твой IP-адрес виден', sub: 'Проверь прокси перед запуском программ.', f };
    if (protection === 'reconnecting') return { state: 'wait', title: 'Переподключаюсь…', sub: [f.country, f.ip].filter(Boolean).join(' · '), f };
    const sub = [f.country, f.ip, f.plan].filter(Boolean).join(' · ');
    // The global status can still describe the previous profile while the new check is starting.
    if (protection === 'protected' && f.check?.done && f.check.result?.hidden && f.check.result.direct_ip) {
      return { state: 'ok', title: 'Защищено', sub, f };
    }
    if (!f.check?.done) {
      return { state: 'ready', title: 'Проверка не выполнена', sub: sub || 'Нажми «Проверить»', f };
    }
    return { state: 'ready', title: 'Прокси подключён', sub: sub || 'Нажми «Проверить»', f };
  }

  let lastTray = '';
  function render() {
    const v = verdict();
    const card = $('homeCard');
    card.dataset.state = v.state;
    textWithTitle($('homeTitle'), v.title);
    textWithTitle($('homeSub'), v.sub);
    const flag = $('homeFlag');
    if (v.f.code && flag.dataset.flag !== v.f.code) setFlag(flag, v.f.code);
    else if (!v.f.code && flag.dataset.flag !== '') { flag.dataset.flag = ''; flag.innerHTML = uiIcon(v.state === 'warn' ? 'shield-alert' : 'shield'); }
    const usable = !!v.f.p && !v.f.gate;
    $('homeBrowser').disabled = !usable || openingBrowserFor !== null;
    $('homeCheck').disabled = !usable || !!v.f.check?.pending;
    $('homeActions').hidden = !usable && !v.f.p;
    $('homeTip').hidden = !v.f.p;
    // The tray shares the card's verdict. Only the admin build includes an address.
    const where = [v.f.country, v.f.ip].filter(Boolean).join(' / ');
    const text = `${v.title}${where && v.state !== 'off' ? ' · ' + where : ''}`;
    if (fromTray && (v.f.gate || v.f.p?.id !== fromTray.id || v.f.check !== fromTray.check)) fromTray = null;
    const notify = fromTray && !fromTray.check.pending && v.state !== 'wait' ? text : null;
    if (isWindows && (text !== lastTray || notify)) {
      lastTray = text;
      invoke('tray_report', { text, tooltip: `Antidex · ${text}`, notify }).catch(() => {});
    }
    if (notify) fromTray = null;
  }

  async function openBrowser() {
    if (!browserReady) { $('installBtn').click(); say('Скачиваю браузер Antidex…'); return; }
    $('pOpen').click();
  }
  function say(text, kind) { msg('homeMsg', text, kind); }
  $('homeBrowser').onclick = openBrowser;
  $('homeCheck').onclick = () => { say(''); runCheck(true); };

  // the tray's «Открыть браузер» and «Проверить IP» work with the window hidden
  listen('tray:open-browser', () => openBrowser()).catch(() => {});
  listen('tray:check', () => {
    if (!current || gateNeeded()) { render(); return; }
    const id = current.id;
    runCheck(true);
    // runCheck installs a fresh object before its first await or keeps the check already in flight.
    const check = profileChecks.get(id);
    fromTray = check?.pending ? { id, check } : null;
  }).catch(() => {});

  let protectionRevision = 0;
  let lastProfileId = current?.id || null;
  listen('protection:status', ({ payload }) => {
    protectionRevision++;
    protection = payload;
    render();
  }).catch(() => {});
  {
    const rev = protectionRevision;
    invoke('protection_status').then(status => {
      if (status && rev === protectionRevision) {
        protection = status;
        render();
      }
    }).catch(() => {});
  }
  for (const name of ['app:profile-check', 'app:account-changed', 'app:login-status']) document.addEventListener(name, render);
  // one quick check when the app opens or switches to an unchecked profile (#218)
  let checkedOnce = false, checkTimer = 0;
  document.addEventListener('app:account-reset', () => {
    clearTimeout(checkTimer);
    checkTimer = 0;
    checkedOnce = false;
    protection = 'disconnected';
    protectionRevision++;
    fromTray = null;
    render();
  });
  const checkOnce = () => {
    if (checkedOnce || checkTimer || !current || gateNeeded()) return;
    checkTimer = setTimeout(() => {
      checkTimer = 0;
      const c = current && profileChecks.get(current.id);
      if (!current || gateNeeded()) return;   // not ready yet: the next profile or account event tries again
      checkedOnce = true;
      if (!c?.result && !c?.pending) runCheck(true);
    }, 600);
  };
  document.addEventListener('app:profile-changed', () => {
    const id = current?.id || null;
    if (id !== lastProfileId) {
      lastProfileId = id;
      clearTimeout(checkTimer);
      checkTimer = 0;
      checkedOnce = false;
      protection = 'disconnected';
      protectionRevision++;
    }
    render();
    checkOnce();
  });
  document.addEventListener('app:account-changed', checkOnce);
  // the browser's own messages (opening, errors) show under the home buttons too
  new MutationObserver(() => { const m = $('pMsg'); $('homeMsg').textContent = m.textContent; $('homeMsg').className = m.className; render(); })
    .observe($('pMsg'), { childList: true, characterData: true, subtree: true, attributes: true, attributeFilter: ['class'] });
  render();
  checkOnce();   // the profile and the account may have loaded before this script ran
})();
