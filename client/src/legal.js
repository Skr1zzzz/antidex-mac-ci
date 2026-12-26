// All sign-in entry points share these two choices. An acknowledgement of storage is independent.
function showLoginConsent() {
  const dialog = $('loginConsent');
  if (dialog.open) return;
  $('acceptTerms').checked = $('acceptData').checked = false;
  $('consentContinue').disabled = true;
  dialog.showModal();
}

(() => {
  const reader = $('legalReader');
  const select = $('legalSelect');
  for (const [slug, doc] of Object.entries(legalDocs)) select.add(new Option(doc.label, slug));

  function showDocument(slug) {
    select.value = slug;
    // Only the escaped, bundled articles produced by server.anon_server.legal.
    $('legalArticle').innerHTML = legalDocs[slug].html;
    reader.querySelector('.legal-scroll').scrollTop = 0;
    if (!reader.open) reader.showModal();
  }
  select.onchange = () => showDocument(select.value);
  $('legalClose').onclick = () => reader.close();
  for (const button of document.querySelectorAll('[data-legal]')) {
    button.onclick = () => showDocument(button.dataset.legal);
  }

  const consent = $('loginConsent');
  const accepted = () => $('acceptTerms').checked && $('acceptData').checked;
  consent.onchange = () => { $('consentContinue').disabled = !accepted(); };
  $('consentCancel').onclick = () => consent.close();
  $('consentContinue').onclick = () => {
    if (!consent.open || !accepted()) return;
    consent.close();
    beginTelegramLogin();
  };

  const notice = $('storageNotice');
  const key = 'storageNoticeAccepted.v1';
  try { notice.hidden = localStorage.getItem(key) === '1'; }
  catch { notice.hidden = false; }
  $('storageAccept').onclick = () => {
    notice.hidden = true;
    try { localStorage.setItem(key, '1'); } catch { /* Dismiss for this session. */ }
  };
})();
