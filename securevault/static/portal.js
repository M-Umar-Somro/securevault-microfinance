const reveal = document.querySelector('#reveal');
if (reveal) {
  const password = document.querySelector('#password');
  reveal.hidden = false;
  reveal.addEventListener('click', () => {
    const show = password.type === 'password';
    password.type = show ? 'text' : 'password';
    reveal.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });
}

let tableIdx = 0;
for (const table of document.querySelectorAll('table')) {
  if (!table.tHead) continue;
  const headings = Array.from(table.tHead.rows[0].cells, cell => cell.textContent);
  const rows = Array.from(table.tBodies[0].rows);
  for (const row of rows) {
    for (const cell of row.cells) cell.dataset.label = headings[cell.cellIndex];
  }
  table.classList.add('stack');
  if (!table.dataset.search) continue;

  tableIdx++;
  const toolbar = document.createElement('div');
  toolbar.className = 'toolbar';
  const search = document.createElement('input');
  search.type = 'search';
  search.id = `table-search-${tableIdx}`;
  search.name = `table_search_${tableIdx}`;
  search.placeholder = table.dataset.search;
  search.setAttribute('aria-label', search.placeholder);
  toolbar.append(search);
  const status = document.createElement('select');
  if (table.hasAttribute('data-loans')) {
    status.id = `table-status-${tableIdx}`;
    status.name = `table_status_${tableIdx}`;
    status.setAttribute('aria-label', 'Loan status');
    status.add(new Option('All statuses', ''));
    for (const value of ['Pending', 'Approved', 'Rejected']) {
      status.add(new Option(value, value.toLowerCase()));
    }
    status.value = new URLSearchParams(location.search).get('status') || '';
    toolbar.append(status);
  }
  const count = document.createElement('span');
  count.className = 'muted';
  count.setAttribute('role', 'status');
  toolbar.append(count);
  table.before(toolbar);

  function filter() {
    const query = search.value.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {
      row.hidden = (status.value && row.dataset.status !== status.value) ||
        !row.textContent.toLowerCase().includes(query);
      if (!row.hidden) visible++;
    }
    count.textContent = visible ? visible + ' of ' + rows.length :
      (rows.length ? 'No matches' : 'No records yet');
    table.hidden = !visible;
  }
  search.addEventListener('input', filter);
  status.addEventListener('change', filter);
  filter();
}

// Live Demo TOTP Copy, Fill & 30-second Auto-Refresh (CSP-compliant, zero inline JS)
function copyText(text, btn) {
  const done = () => {
    const prev = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(() => {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      done();
    });
  } else {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    done();
  }
}

document.addEventListener('click', (e) => {
  const copyBtn = e.target.closest('[data-copy-totp]');
  if (copyBtn) {
    copyText(copyBtn.dataset.copyTotp, copyBtn);
    return;
  }
  const fillBtn = e.target.closest('[data-fill-totp]');
  if (fillBtn) {
    const target = document.querySelector(fillBtn.dataset.fillTarget);
    if (target) {
      target.value = fillBtn.dataset.fillTotp;
      target.focus();
    }
  }
});

const totpEndpointEl = document.querySelector('[data-totp-endpoint]');
if (totpEndpointEl) {
  const endpoint = totpEndpointEl.dataset.totpEndpoint;
  const globalBadge = document.querySelector('[data-totp-countdown]');
  let remaining = parseInt(globalBadge ? globalBadge.dataset.totpCountdown : '30', 10) || 30;

  function renderCountdown(secs) {
    if (globalBadge && globalBadge.classList.contains('badge')) {
      globalBadge.textContent = `Refreshes in ${secs}s`;
    }
    for (const el of document.querySelectorAll('[data-totp-timer]')) {
      el.textContent = `${secs}s`;
    }
    const pct = Math.max(0, Math.min(100, (secs / 30) * 100));
    for (const bar of document.querySelectorAll('[data-totp-bar]')) {
      bar.style.width = `${pct}%`;
    }
  }

  async function refreshTotpCodes() {
    try {
      const resp = await fetch(endpoint, { credentials: 'same-origin', cache: 'no-store' });
      if (!resp.ok) return;
      const data = await resp.json();
      remaining = data.remaining || 30;
      const byUser = {};
      for (const item of data.entries || []) byUser[item.username] = item.code;

      for (const box of document.querySelectorAll('[data-totp-user]')) {
        const code = byUser[box.dataset.totpUser];
        if (!code) continue;
        const codeEl = box.querySelector('[data-totp-code]');
        if (codeEl) {
          codeEl.textContent = box.classList.contains('demo-totp-inline')
            ? code
            : `${code.slice(0, 3)} ${code.slice(3)}`;
        }
        const cp = box.querySelector('[data-copy-totp]');
        if (cp) cp.dataset.copyTotp = code;
        const fl = box.querySelector('[data-fill-totp]');
        if (fl) fl.dataset.fillTotp = code;
      }
      renderCountdown(remaining);
    } catch (_) {
      // Ignore transient network errors
    }
  }

  renderCountdown(remaining);
  setInterval(() => {
    remaining -= 1;
    if (remaining <= 0) {
      remaining = 30;
      refreshTotpCodes();
    } else {
      renderCountdown(remaining);
    }
  }, 1000);
}
