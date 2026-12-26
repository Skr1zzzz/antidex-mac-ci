(() => {
  const proxyProfile = () => !gateNeeded() && current?.id;

  // Custom programs belong to the admin edition and are saved per profile.
  const list = $('appsList');
  const address = $('appsAddress');
  let view = null;

  function showAddress(value) {
    address.value = value;
    address.hidden = $('appsCopy').hidden = !value;
    $('appsCheck').textContent = value ? 'Проверить снова' : 'Показать адрес';
  }

  function showEmpty() {
    $('appsEmpty').hidden = list.childElementCount > 0;
  }

  function addRow(program) {
    const row = $('appRowTemplate').content.firstElementChild.cloneNode(true);
    const field = selector => row.querySelector(selector);
    field('.app-file b').textContent = program.path.split(/[\\/]/).pop();
    field('.app-file .d').textContent = program.path;
    field('.app-chromium').checked = program.chromium;
    field('.app-java').checked = program.java;
    const launch = field('.app-launch');
    const remove = field('.app-remove');
    const output = field('.app-output');
    launch.onclick = async () => {
      const options = {
        args: field('.app-args').value.split(/\r?\n/).filter(arg => arg !== ''),
        chromium: field('.app-chromium').checked,
        java: field('.app-java').checked,
        capture: field('.app-capture').checked,
      };
      output.hidden = true;
      remove.disabled = true;
      await run(launch, 'launch_program', { programId: program.id, options }, result => {
        showAddress(result.relay);
        const out = result.output;
        const warning = result.patch_note && result.patch_note !== 'обход применён' ? result.patch_note : '';
        if (!out) {
          msg('appsMsg', warning ? `Приложение запущено. ${warning}` : 'Приложение запущено.', warning ? 'err' : 'ok');
          return;
        }
        output.textContent = [warning, out.stdout, out.stderr, out.truncated && 'Часть вывода скрыта.'].filter(Boolean).join('\n');
        output.hidden = !output.textContent;
        if (out.success) msg('appsMsg', 'Команда завершилась.', 'ok');
        else msg('appsMsg', out.code == null ? 'Команда прервана.' : `Команда завершилась с кодом ${out.code}.`, 'err');
      }, 'Проверяем выход прокси…');
      remove.disabled = false;
    };
    remove.onclick = async () => {
      const wasFocused = document.activeElement === remove;
      const shouldRestoreFocus = () => wasFocused && !$('view-connect').hidden &&
        (document.activeElement === remove || document.activeElement === document.body);
      launch.disabled = true;
      await run(remove, 'remove_program', { programId: program.id }, () => {
        const restore = shouldRestoreFocus();
        const next = row.nextElementSibling || row.previousElementSibling;
        row.remove();
        showEmpty();
        if (restore) (next?.querySelector('.app-launch:not(:disabled)') || $('appsAdd')).focus();
      });
      launch.disabled = false;
      if (row.isConnected && shouldRestoreFocus()) remove.focus({ preventScroll: true });
    };
    list.append(row);
  }

  async function run(button, command, args, show, pending = '') {
    if (!view?.id) return;
    const active = view;
    button.disabled = true;
    msg('appsMsg', pending);
    try {
      const result = await invoke(command, { id: active.id, ...args });
      if (view === active) {
        msg('appsMsg', '');
        show(result);
      }
    } catch (error) {
      if (view === active) {
        if (command === 'launch_program' || command === 'program_relay') showAddress('');
        msg('appsMsg', String(error), 'err');
      }
    } finally {
      if (view === active) button.disabled = false;
    }
  }

  function sync() {
    if (!isAdmin()) return;
    const id = proxyProfile() || null;
    $('appsCustom').hidden = !id;
    $('appsAdd').hidden = !id || isMac;
    if (view?.id !== id) {
      view = { id, requested: false };
      list.replaceChildren();
      $('appsEmpty').hidden = true;
      $('appsAdd').disabled = $('appsCheck').disabled = false;
      showAddress('');
      msg('appsMsg', '');
    }
    if (isMac || !id || view.requested || $('view-connect').hidden) return;
    const active = view;
    view.requested = true;
    let loaded = false;
    run($('appsAdd'), 'list_programs', {}, programs => {
      programs.forEach(addRow);
      showEmpty();
      loaded = true;
    }).then(() => { if (!loaded) active.requested = false; });
  }

  // ---------- picker of installed programs: Start Menu shortcuts with their own icons (installed.rs);
  // the file dialog stays as «Выбрать файл вручную…» for programs that have no shortcut
  const picker = $('appsPicker'), grid = $('appsGrid'), search = $('appsSearch');
  let installed = null, scanError = '';   // scanned once per app run, on the first open
  const addedPaths = () => new Set([...list.querySelectorAll('.app-file .d')].map(d => d.textContent.toLowerCase()));
  function renderPicker() {
    const q = search.value.trim().toLowerCase();
    const added = addedPaths();
    const shown = (installed || []).filter(app => !q || app.name.toLowerCase().includes(q) || app.path.toLowerCase().includes(q));
    grid.replaceChildren(...shown.map(app => {
      const tile = document.createElement('button');
      tile.type = 'button';
      tile.className = 'app-tile';
      tile.title = app.name + '\n' + app.path;
      const pic = document.createElement(app.icon ? 'img' : 'span');
      if (app.icon) { pic.src = app.icon; pic.alt = ''; } else { pic.className = 'app-tile-blank'; pic.innerHTML = uiIcon('square-terminal'); }
      const name = document.createElement('span');
      name.className = 'app-tile-name';
      name.textContent = app.name;
      tile.append(pic, name);
      if (added.has(app.path.toLowerCase())) {
        tile.disabled = true;
        tile.classList.add('added');
        tile.title += '\nУже добавлено';
        tile.insertAdjacentHTML('beforeend', uiIcon('check', 'app-tile-check'));
      }
      tile.onclick = () => pickInstalled(app, tile);
      return tile;
    }));
    $('appsGridState').textContent = scanError ? '' : installed === null ? 'Ищу программы в меню «Пуск»…'
      : shown.length ? '' : q ? 'Ничего не нашлось. Можно выбрать файл вручную.' : 'В меню «Пуск» программ не нашлось. Выбери файл вручную.';
    $('appsGridState').classList.toggle('loading', installed === null && !scanError);
  }
  async function openPicker() {
    if (!view?.id) return;
    search.value = '';
    msg('appsPickMsg', '');
    picker.hidden = false;
    if (installed === null) scanError = '';
    renderPicker();
    if (installed !== null) return;
    try { installed = await invoke('installed_programs'); }
    catch (error) { scanError = String(error); msg('appsPickMsg', 'Не получилось прочитать меню «Пуск»: ' + scanError, 'err'); }
    renderPicker();
  }
  async function pickInstalled(app, tile) {
    const active = view;
    if (!active?.id) return;
    tile.disabled = true;
    msg('appsPickMsg', '');
    try {
      const program = await invoke('add_program_path', { id: active.id, path: app.path });
      if (view !== active) return;
      addRow(program);
      showEmpty();
      picker.hidden = true;
      msg('appsMsg', `«${app.name}» добавлено.`, 'ok');
    } catch (error) {
      tile.disabled = false;
      msg('appsPickMsg', String(error), 'err');
    }
  }
  search.oninput = renderPicker;
  search.onkeydown = event => { if (event.key === 'Enter') { event.preventDefault(); grid.querySelector('.app-tile:not(:disabled)')?.click(); } };
  $('appsPickerClose').onclick = () => { picker.hidden = true; };
  $('appsBrowse').onclick = () => {
    picker.hidden = true;
    run($('appsAdd'), 'add_program', {}, program => {
      if (program) addRow(program);
      showEmpty();
    });
  };
  $('appsAdd').onclick = openPicker;
  $('appsCheck').onclick = () => run($('appsCheck'), 'program_relay', {}, showAddress, 'Проверяем выход прокси…');
  $('appsCopy').onclick = async () => {
    const active = view;
    try {
      await navigator.clipboard.writeText(address.value);
      if (view === active) msg('appsMsg', 'Адрес скопирован.', 'ok');
    } catch (_) {
      if (view === active) {
        address.select();
        msg('appsMsg', 'Скопируй выделенный адрес.');
      }
    }
  };
  document.addEventListener('app:profile-changed', sync);
  document.addEventListener('app:tab-changed', ({ detail }) => { if (detail === 'connect') sync(); });
  sync();
})();
