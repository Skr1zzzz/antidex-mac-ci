(() => {
  const palette = $('commandPalette');
  const query = $('commandQuery');
  const items = $('commandItems');
  const shell = document.querySelector('.app');
  let page = 'commands';
  let actions = [];
  let active = 0;

  // The launcher's commands: go to a section, start or install a program through the proxy, switch the profile.
  const go = (tab, focus) => () => { showTab(tab); if (focus) $(focus)?.focus({ preventScroll: true }); };
  function commands() {
    const list = [
      { label: 'Запустить или установить программу', icon: 'play', next: 'programs' },
      { label: 'Программы', icon: 'layout-grid', run: go('connect') },
      { label: 'Прокси', icon: 'shield-check', run: go('profile') },
      { label: 'Открыть браузер Antidex', icon: 'globe', run: () => $('homeBrowser').click() },
      { label: 'Проверить выход прокси', icon: 'shield-check', run: () => { showTab('profile'); const run = $('homeCheck'); if (run && !run.disabled) run.click(); } },
      { label: 'Проверить обход Antigravity', icon: 'search-check', keywords: 'обход патч antigravity patch проверить статус',
        run: () => window.antidexPrograms.checkAntigravity() },
      { label: 'Инструменты ИИ (2FA и CDK)', icon: 'key-round', keywords: '2fa totp cdk парсер код ключ активация cockpit tools инструменты ии',
        run: () => window.shopAccounts.open('parser') },
      ...(acct.logged_in ? [{ label: 'Телефон · Antidex Mobile', icon: 'smartphone',
        keywords: 'android apk qr вход', run: go('phone') }] : []),
      ...(profiles.length > 1 ? [{ label: 'Сменить профиль', icon: 'globe', next: 'profiles' }] : []),
      { label: 'Настройки', icon: 'settings', run: go('settings') },
      ...(isWindows && isAdmin() ? [{ label: 'Единый шлюз Cockpit', icon: 'key-round',
        keywords: 'cockpit tools codex gpt google gemini antigravity agy квота локальный шлюз аккаунтов',
        run: () => { $('cockpitCard').open = true; showTab('shop'); $('cockpitHeading').focus(); } }] : []),
    ];
    return list;
  }

  function programActions() {
    if (window.antidexPrograms?.list) {
      return window.antidexPrograms.list().map(tool => ({
        label: tool.name,
        badge: tool.badge || '',
        keywords: tool.id.startsWith('get-') ? 'microsoft store'
          : tool.kind === 'autonomous' ? 'автономные агенты автономный autonomous' : tool.kind === 'agent' ? 'консольные агенты консольный cli' : '',
        icon: tool.install ? 'download' : tool.kind === 'terminal' || tool.kind === 'agent' || tool.kind === 'autonomous' ? 'square-terminal' : tool.web ? 'globe' : 'layout-grid',
        run: () => window.antidexPrograms.run(tool.id),
      }));
    }
    return (window.connectPrograms?.list() || []).map(tool => ({
      label: tool.name,
      icon: tool.command || tool.id === 'terminal' ? 'square-terminal' : tool.id === 'browser' ? 'globe' : 'layout-grid',
      run: () => window.connectPrograms.launch(tool.id),
    }));
  }

  function profileActions() {
    return profiles.map(profile => ({
      label: profile.name,
      badge: 'Профиль',
      icon: 'globe',
      run: () => { select(profile.id); showTab('profile'); },
    }));
  }

  // Only index setting titles, never account details. A result takes focus without pressing any button.
  function settingActions() {
    const titles = [...document.querySelectorAll('#view-settings .general-setting:not([hidden]) .s-row:not([hidden]) .s-title')];
    if (isAdmin()) titles.push($('devModeLabel'));
    return titles.filter(title => isAdmin() || !title.closest('.admin-only')).map(title => ({
      label: title.textContent.trim(),
      badge: 'Настройки',
      icon: 'settings',
      run: () => {
        showTab('settings');
        const row = title.closest('.s-row');
        row.tabIndex = -1;
        row.focus({ preventScroll: true });
        row.scrollIntoView({ block: 'center' });
      },
    }));
  }

  function choices(filter) {
    if (page === 'programs') return programActions();
    if (page === 'profiles') return profileActions();
    if (!filter) return commands();
    return [...commands(),
      ...programActions(), ...profileActions(), ...settingActions()];
  }

  function markActive(index) {
    active = index;
    Array.from(items.children).forEach((button, i) => {
      button.classList.toggle('active', i === active);
      button.setAttribute('aria-selected', String(i === active));
    });
    const button = items.children[active];
    query.setAttribute('aria-activedescendant', button.id);
    button.scrollIntoView({ block: 'nearest' });
  }

  function render(previous) {
    const filter = query.value.trim().toLocaleLowerCase();
    const terms = filter.split(/\s+/);
    actions = choices(filter).filter(action => {
      const text = [action.label, action.badge, action.keywords].join(' ').toLocaleLowerCase();
      return terms.every(term => text.includes(term));
    });
    items.replaceChildren();
    for (const action of actions) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'command-item';
      const index = items.children.length;
      button.id = 'command-option-' + index;
      button.tabIndex = -1;
      button.setAttribute('role', 'option');
      button.innerHTML = `<span class="command-icon">${uiIcon(action.icon)}</span><span class="command-label"></span>`;
      button.querySelector('.command-label').textContent = action.label;
      if (action.badge) {
        const badge = document.createElement('span');
        badge.className = 'command-badge';
        badge.textContent = action.badge;
        button.append(badge);
      } else if (action.shortcut) {
        const shortcut = document.createElement('kbd');
        shortcut.textContent = action.shortcut;
        button.append(shortcut);
      } else if (action.next) button.insertAdjacentHTML('beforeend', uiIcon('chevron-right'));
      button.onpointerenter = event => { if (event.pointerType === 'mouse' && active !== index) markActive(index); };
      button.onfocus = () => { if (active !== index) markActive(index); };
      button.onclick = () => run(action);
      items.append(button);
    }
    if (actions.length) {
      const index = previous ? actions.findIndex(a => a.label === previous.label && a.badge === previous.badge) : 0;
      markActive(Math.max(0, index));
    } else {
      query.removeAttribute('aria-activedescendant');
      const empty = document.createElement('p');
      empty.className = 'command-empty muted';
      empty.textContent = 'Ничего не найдено';
      items.append(empty);
    }
  }

  function showPage(next) {
    page = next;
    const hint = { commands: 'Команды, программы, профили и настройки…', programs: 'Какую программу запустить…', profiles: 'Выберите профиль…' }[page];
    query.placeholder = hint;
    query.setAttribute('aria-label', hint);
    query.value = '';
    render();
    query.focus();
  }

  function run(action) {
    if (action.next) { showPage(action.next); return; }
    closePalette();
    action.run();
  }

  function openPalette() {
    if (!pMenu.hidden) profileMenu(false, true);
    if (!palette.open) palette.showModal();
    query.setAttribute('aria-expanded', 'true');
    showPage('commands');
  }

  // Esc, a click outside, the × button or the palette shortcut close it without running anything
  function closePalette() {
    if (!palette.open) return;
    query.setAttribute('aria-expanded', 'false');
    query.removeAttribute('aria-activedescendant');
    palette.close();
  }
  function togglePalette() {
    if (palette.open) closePalette(); else openPalette();
  }

  $('commandOpen').onclick = openPalette;
  $('commandOpen').setAttribute('aria-keyshortcuts', isMac ? 'Meta+K' : 'Control+K');
  $('commandClose').onclick = closePalette;
  palette.addEventListener('click', event => {
    if (event.target !== palette) return; // a click on the backdrop lands on the dialog itself
    const r = palette.getBoundingClientRect();
    const inside = event.clientX >= r.left && event.clientX <= r.right && event.clientY >= r.top && event.clientY <= r.bottom;
    if (!inside) closePalette();
  });
  query.addEventListener('input', () => render());
  // Scans can complete after the palette opens. Keep the current selection while the list catches up.
  for (const event of ['app:programs-changed', 'app:profile-changed']) {
    document.addEventListener(event, () => { if (palette.open) render(actions[active]); });
  }
  palette.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !event.isComposing) {
      // the first Esc in a sub-list goes back to the commands; otherwise it closes, even with text typed
      event.preventDefault();
      if (page !== 'commands') showPage('commands'); else closePalette();
      return;
    }
    if (event.key === 'Tab' && !event.altKey && !event.ctrlKey && !event.metaKey) {
      event.preventDefault();
      (document.activeElement === query ? $('commandClose') : query).focus();
      return;
    }
    if (event.isComposing || !actions.length) return;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      const step = event.key === 'ArrowDown' ? 1 : -1;
      const row = Array.from(items.children).indexOf(event.target);
      query.focus();
      markActive(((row === -1 ? active : row) + step + actions.length) % actions.length);
    } else if (event.key === 'Enter' && event.target === query) {
      event.preventDefault();
      run(actions[active]);
    }
  });

  document.addEventListener('keydown', event => {
    if (event.defaultPrevented || event.isComposing || shell.inert) return;
    const primary = isMac ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey;
    if (primary && !event.altKey && !event.shiftKey && (event.code === 'KeyK' || /^k$/i.test(event.key))) {
      event.preventDefault();
      if (!event.repeat) togglePalette();
    } else if (event.key === 'Escape' && palette.open) {
      event.preventDefault();
      closePalette();
    }
  });
})();
