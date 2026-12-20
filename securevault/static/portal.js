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
