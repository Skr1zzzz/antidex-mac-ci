// The app shell of the launcher: the sidebar (profile, search, sections, status), hiding it, the quick theme switch
// and the settings contents. Navigation still goes through showTab (app.js).
(() => {
  const root = document.documentElement;
  const side = $('tabs');

  // ---------- the section the window shows (CSS uses it for per-page layout)
  const setSection = tab => { root.dataset.section = tab; };
  document.addEventListener('app:tab-changed', event => setSection(event.detail));
  setSection(document.querySelector('.view:not([hidden])')?.id.replace('view-', '') || 'connect');

  // the narrow window shows the sidebar as icons: every item keeps its name as a tooltip
  for (const item of side.querySelectorAll('.side-launch .side-item, #profileSwitch, #acct, #windowProtection')) {
    if (!item.title) item.title = item.querySelector('.side-text, .ps-name, .plan-title, span')?.textContent.trim() || '';
  }
  // ---------- the sidebar hides completely (Ctrl+B)
  function setHidden(hidden) {
    root.toggleAttribute('data-side-hidden', hidden);
    $('sideShow').hidden = !hidden;
    side.inert = hidden;
    localStorage.setItem('sideHidden', hidden ? '1' : '');
  }
  $('sideHide').onclick = () => { setHidden(true); $('sideShow').focus(); };
  $('sideShow').onclick = () => { setHidden(false); $('sideHide').focus(); };
  if (false) document.addEventListener('keydown', event => {
    if (event.code !== 'KeyB' || event.altKey || event.shiftKey || event.repeat) return;
    if (!(isMac ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey)) return;
    if (document.querySelector('dialog[open], .modal:not([hidden])')) return;
    event.preventDefault();
    const hide = !root.hasAttribute('data-side-hidden');
    const inside = side.contains(document.activeElement);
    const lost = document.activeElement === $('sideShow') || document.activeElement === document.body;
    setHidden(hide);
    if (hide && inside) $('sideShow').focus();   // the hidden sidebar is inert: keep the keyboard somewhere visible
    else if (!hide && lost) $('sideHide').focus();
  });
  // the owner (VM run): the sidebar is never hidden; a stored «hidden» from before comes back shown
  setHidden(false);

  // ---------- «Проверка»: opening it runs the exit check once, when nothing has been checked yet
  const CHECK_TEXT = { protected: 'Защищено: трафик идёт через прокси', leak: 'Утечка: адрес виден мимо прокси', disconnected: 'Прокси не подключён', reconnecting: 'Переподключение…' };
  document.addEventListener('app:tab-changed', event => {
    if (event.detail !== 'check') return;
    const run = $('runCheck');
    if (run && !run.disabled && /не запускалась/.test($('checkStatus').textContent)) run.click();
  });
  listen('protection:status', ({ payload }) => {
    const text = CHECK_TEXT[payload] || '';
    $('sideChecks').textContent = payload === 'leak' ? text : '';
  });

  // ---------- quick theme switch: the same buttons as in «Настройки», so both stay in step
  const THEME_ORDER = ['graphite', 'mono', 'light'];
  const themeIcon = () => { $('sideTheme').innerHTML = uiIcon(root.dataset.theme === 'light' ? 'sun' : 'moon'); };
  $('sideTheme').onclick = () => {
    const saved = localStorage.getItem('theme');
    const next = THEME_ORDER[(THEME_ORDER.indexOf(saved === 'system' ? root.dataset.theme : saved) + 1) % THEME_ORDER.length];
    document.querySelector(`#theme button[data-v="${next}"]`)?.click();
  };
  new MutationObserver(themeIcon).observe(root, { attributes: true, attributeFilter: ['data-theme'] });
  themeIcon();

  // ---------- settings: contents on the left, a way back (arrow, Esc)
  const SETTINGS_SECTIONS = [   // [section title id or text, icon]
    ['Интерфейс', 'sliders-horizontal'],
    ['Защита Windows', 'shield-check'], ['Аккаунт и телефон', 'circle-user-round'],
    ['Поддержка и документы', 'headphones'], ['О программе', 'info'],
  ];
  const settingsPage = document.querySelector('#view-settings .settings-page');
  const settingsView = $('view-settings');
  const settingsNav = document.createElement('nav');
  settingsNav.className = 'settings-nav';
  settingsNav.setAttribute('aria-label', 'Разделы настроек');
  settingsView.insertBefore(settingsNav, settingsPage);
  const tile = icon => { const span = document.createElement('span'); span.className = 'set-tile'; span.innerHTML = uiIcon(icon); return span; };
  let spy, pinnedUntil = 0;
  function buildSettingsNav() {
    const entries = [];
    for (const [key, icon] of SETTINGS_SECTIONS) {
      const heading = key.endsWith('Heading') ? $(key) : [...settingsPage.querySelectorAll('.settings-group > h2')].find(h => h.textContent.trim() === key);
      const group = heading?.closest('.settings-group');
      if (!group || group.hidden || group.closest('[hidden]')) continue;
      entries.push({ group, heading, icon, title: heading.textContent.trim() });
    }
    settingsNav.replaceChildren(...entries.map(entry => {
      const item = document.createElement('button');
      item.type = 'button';
      item.className = 'settings-nav-item';
      item.append(tile(entry.icon), Object.assign(document.createElement('span'), { className: 'side-text', textContent: entry.title }));
      item.onclick = () => {
        pinnedUntil = performance.now() + 900;   // the smooth scroll must not move the highlight on its way
        entry.group.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
        mark(entry.group);
      };
      item._group = entry.group;
      return item;
    }));
    spy?.disconnect();
    spy = new IntersectionObserver(seen => {
      const top = seen.filter(e => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
      if (top && performance.now() > pinnedUntil) mark(top.target);
    }, { root: settingsView, rootMargin: '0px 0px -65% 0px' });
    entries.forEach(entry => spy.observe(entry.group));
  }
  settingsView.addEventListener('scroll', () => {   // at the very end the last short sections never reach the top
    if (performance.now() > pinnedUntil && settingsView.scrollTop + settingsView.clientHeight >= settingsView.scrollHeight - 2) mark(settingsNav.lastElementChild?._group);
  }, { passive: true });
  function mark(group) { for (const item of settingsNav.children) item.classList.toggle('on', item._group === group); }
  let lastSection = isMac || !isAdmin() ? 'profile' : 'connect';   // the user's build is one screen
  document.addEventListener('app:tab-changed', event => {
    if (event.detail === 'settings') requestAnimationFrame(buildSettingsNav);
    else lastSection = event.detail;
  });
  const leaveSettings = () => showTab(lastSection && lastSection !== 'settings' ? lastSection : 'connect');
  $('settingsBack').onclick = leaveSettings;
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing || root.dataset.section !== 'settings') return;
    if (document.querySelector('dialog[open], .modal:not([hidden])') || (typeof openOverlay === 'function' && openOverlay())) return;
    // the first Esc in a text field with something typed only leaves the field; checkboxes and selects go back at once
    if (event.target.matches?.('textarea, [contenteditable], input:not([type]), input:is([type=text], [type=url], [type=password], [type=search], [type=email], [type=number])') && event.target.value) { event.target.blur(); return; }
    event.preventDefault();
    leaveSettings();
  });

  // ---------- «Место на диске»: what Antidex keeps, and one click to drop what the old version left behind
  const mb = n => n >= 1024 ? `${(n / 1024).toFixed(1).replace('.', ',')} ГБ` : `${Math.round(n)} МБ`;
  async function renderDisk() {
    let u;
    try { u = await invoke('disk_usage'); } catch { $('diskRow').hidden = true; return; }
    if (!u) { $('diskRow').hidden = true; return; }
    $('diskRow').hidden = false;
    const parts = [`программа ${mb(u.app_mb)}`, u.browser_mb ? `браузер ${mb(u.browser_mb)}` : 'браузер не скачан', u.profiles_mb ? `профили ${mb(u.profiles_mb)}` : ''];
    if (u.leftovers_mb >= 1) parts.push(`остатки старой версии ${mb(u.leftovers_mb)}`);
    textWithTitle($('diskInfo'), `Всего ${mb(u.total_mb)}: ` + parts.filter(Boolean).join(' · '));
    $('diskClean').hidden = !(u.leftovers_mb >= 1);
  }
  $('diskClean').onclick = async () => {
    const button = $('diskClean');
    if (button.ariaDisabled === 'true') return;
    if (!confirm('Удалить остатки старой версии: обои, старые версии браузера и данные встроенного чата? Профили, браузер и настройки останутся.')) return;
    button.ariaDisabled = 'true';
    try {
      const r = await invoke('disk_cleanup');
      textWithTitle($('diskInfo'), `Освобождено ${mb(r?.freed_mb || 0)}`);
      setTimeout(renderDisk, 1500);
    } catch (e) { textWithTitle($('diskInfo'), String(e?.message || e)); }
    finally { button.ariaDisabled = null; }
  };
  document.addEventListener('app:tab-changed', event => { if (event.detail === 'settings') renderDisk(); });

  window.appShell = { setHidden };
})();
