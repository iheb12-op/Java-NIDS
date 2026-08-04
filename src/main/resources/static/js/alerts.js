/**
 * alerts.js — logique propre à pages/alerts.html
 */

(() => {
  const PAGE_SIZE = 15;

  let allAlerts = [];
  let filtered = [];
  let currentPage = 1;
  let sortKey = 'timestamp';
  let sortDir = 'desc';
  let searchTerm = '';
  let severityFilter = '';
  let typeFilter = '';

  async function loadAlerts() {
    try {
      allAlerts = await Api.getAlerts({ limit: 500, fromDatabase: true });
      populateTypeFilter();
      applyFilters();
    } catch (e) {
      document.getElementById('alertsTableBody').innerHTML =
        `<tr><td colspan="9" class="empty-state"><i class="fa-solid fa-plug-circle-xmark"></i><p>Backend injoignable : ${Utils.escapeHtml(e.message)}</p></td></tr>`;
    }
  }

  function populateTypeFilter() {
    const select = document.getElementById('filterType');
    if (select.dataset.populated) return;
    const types = [...new Set(allAlerts.map(a => a.attackType))];
    select.innerHTML = '<option value="">Tous les types</option>' +
      types.map(t => `<option value="${t}">${t}</option>`).join('');
    select.dataset.populated = '1';
  }

  function applyFilters() {
    filtered = allAlerts.filter(a => {
      const matchesSearch = !searchTerm ||
        (a.sourceIp && a.sourceIp.includes(searchTerm)) ||
        (a.destinationIp && a.destinationIp.includes(searchTerm)) ||
        (a.attackType && a.attackType.toLowerCase().includes(searchTerm.toLowerCase()));
      const matchesSeverity = !severityFilter || a.severity === severityFilter;
      const matchesType = !typeFilter || a.attackType === typeFilter;
      return matchesSearch && matchesSeverity && matchesType;
    });

    filtered.sort((a, b) => {
      let va = a[sortKey], vb = b[sortKey];
      if (sortKey === 'timestamp') { va = new Date(va); vb = new Date(vb); }
      if (va < vb) return sortDir === 'asc' ? -1 : 1;
      if (va > vb) return sortDir === 'asc' ? 1 : -1;
      return 0;
    });

    currentPage = 1;
    renderTable();
  }

  function renderTable() {
    const tbody = document.getElementById('alertsTableBody');
    const start = (currentPage - 1) * PAGE_SIZE;
    const pageItems = filtered.slice(start, start + PAGE_SIZE);

    document.getElementById('alertsResultCount').textContent =
      `${Utils.formatNumber(filtered.length)} alerte(s)`;

    if (!pageItems.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-state"><i class="fa-solid fa-shield"></i><p>Aucune alerte ne correspond à ces critères</p></td></tr>`;
      renderPagination();
      return;
    }

    tbody.innerHTML = pageItems.map((a, idx) => `
      <tr class="fade-in" data-index="${start + idx}">
        <td>${Utils.formatDate(a.timestamp)}</td>
        <td class="text-muted">${Utils.formatTime(a.timestamp)}</td>
        <td>${Utils.escapeHtml(a.attackType)}</td>
        <td class="ip-cell">${Utils.escapeHtml(a.sourceIp || '-')}</td>
        <td class="ip-cell">${Utils.escapeHtml(a.destinationIp || '-')}</td>
        <td>${a.protocol || 'TCP'}</td>
        <td><span class="sev-badge sev-${a.severity}">${a.severity}</span></td>
        <td><span class="status-chip">Journalisée</span></td>
        <td><button class="btn btn-ghost btn-icon-only view-detail-btn" data-index="${start + idx}"><i class="fa-solid fa-eye"></i></button></td>
      </tr>`).join('');

    tbody.querySelectorAll('tr').forEach(row => {
      row.addEventListener('click', (e) => {
        if (e.target.closest('button')) return;
        openDetailPanel(filtered[Number(row.dataset.index)]);
      });
    });
    tbody.querySelectorAll('.view-detail-btn').forEach(btn => {
      btn.addEventListener('click', () => openDetailPanel(filtered[Number(btn.dataset.index)]));
    });

    renderPagination();
  }

  function renderPagination() {
    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    const container = document.getElementById('paginationControls');
    document.getElementById('pageIndicator').textContent = `Page ${currentPage} / ${totalPages}`;

    let html = `<button id="prevPageBtn" ${currentPage === 1 ? 'disabled' : ''}><i class="fa-solid fa-chevron-left"></i></button>`;
    for (let p = 1; p <= totalPages; p++) {
      if (p === 1 || p === totalPages || Math.abs(p - currentPage) <= 1) {
        html += `<button class="page-btn ${p === currentPage ? 'active' : ''}" data-page="${p}">${p}</button>`;
      } else if (Math.abs(p - currentPage) === 2) {
        html += `<span style="padding:0 4px; color: var(--text-muted);">…</span>`;
      }
    }
    html += `<button id="nextPageBtn" ${currentPage === totalPages ? 'disabled' : ''}><i class="fa-solid fa-chevron-right"></i></button>`;
    container.innerHTML = html;

    container.querySelector('#prevPageBtn')?.addEventListener('click', () => { currentPage--; renderTable(); });
    container.querySelector('#nextPageBtn')?.addEventListener('click', () => { currentPage++; renderTable(); });
    container.querySelectorAll('.page-btn').forEach(btn => {
      btn.addEventListener('click', () => { currentPage = Number(btn.dataset.page); renderTable(); });
    });
  }

  function openDetailPanel(alert) {
    if (!alert) return;
    document.getElementById('detailAttackType').textContent = alert.attackType;
    document.getElementById('detailSeverityBadge').innerHTML = `<span class="sev-badge sev-${alert.severity}">${alert.severity}</span>`;
    document.getElementById('detailSourceIp').textContent = alert.sourceIp || '-';
    document.getElementById('detailDestIp').textContent = alert.destinationIp || '-';
    document.getElementById('detailTimestamp').textContent = new Date(alert.timestamp).toLocaleString('fr-FR');
    document.getElementById('detailRuleId').textContent = alert.attackType;
    document.getElementById('detailDescription').textContent = alert.details || 'Aucun détail supplémentaire fourni par le moteur de détection.';

    document.getElementById('sidePanel').classList.add('open');
    document.getElementById('sidePanelOverlay').classList.add('open');
  }

  function closeDetailPanel() {
    document.getElementById('sidePanel').classList.remove('open');
    document.getElementById('sidePanelOverlay').classList.remove('open');
  }

  function wireControls() {
    document.getElementById('searchInput').addEventListener('input', Utils.debounce((e) => {
      searchTerm = e.target.value.trim();
      applyFilters();
    }, 200));

    document.getElementById('filterSeverity').addEventListener('change', (e) => {
      severityFilter = e.target.value; applyFilters();
    });
    document.getElementById('filterType').addEventListener('change', (e) => {
      typeFilter = e.target.value; applyFilters();
    });

    document.querySelectorAll('.data-table thead th[data-sort]').forEach(th => {
      th.addEventListener('click', () => {
        const key = th.dataset.sort;
        if (sortKey === key) { sortDir = sortDir === 'asc' ? 'desc' : 'asc'; }
        else { sortKey = key; sortDir = 'desc'; }
        applyFilters();
      });
    });

    document.getElementById('exportCsvBtn').addEventListener('click', () => {
      Utils.exportToCsv('jnids-alerts.csv', filtered);
    });
    document.getElementById('exportJsonBtn').addEventListener('click', () => {
      Utils.exportToJson('jnids-alerts.json', filtered);
    });

    document.getElementById('sidePanelClose').addEventListener('click', closeDetailPanel);
    document.getElementById('sidePanelOverlay').addEventListener('click', closeDetailPanel);
  }

  window.addEventListener('jnids:refresh', loadAlerts);
  document.addEventListener('DOMContentLoaded', () => {
    wireControls();
    loadAlerts();
    setInterval(loadAlerts, 5000);
  });
})();
