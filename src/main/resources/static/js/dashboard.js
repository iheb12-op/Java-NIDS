/**
 * dashboard.js — logique propre à pages/dashboard.html
 */

(() => {
  const REFRESH_MS = 3000;

  async function refresh() {
    try {
      const [stats, recentAlerts] = await Promise.all([
        Api.getStatistics(),
        Api.getAlerts({ limit: 200, fromDatabase: true })
      ]);
      renderStatCards(stats);
      renderCharts(stats, recentAlerts);
      renderRecentAlertsTable(recentAlerts.slice(0, 8));
      hideEmptyState();
    } catch (e) {
      showEmptyState(e.message);
    }
  }

  function setStat(id, value) {
    const el = document.getElementById(id);
    if (!el) return;
    Utils.animateCount(el, value);
  }

  function renderStatCards(stats) {
    setStat('statTotalPackets', stats.totalPacketsCaptured || 0);
    setStat('statTotalAlerts', stats.totalAlertsAllTime || 0);
    setStat('statPortScan', (stats.alertsByType && stats.alertsByType.PORT_SCAN) || 0);
    setStat('statSynFlood', (stats.alertsByType && stats.alertsByType.SYN_FLOOD) || 0);
    setStat('statArpSpoof', (stats.alertsByType && stats.alertsByType.ARP_SPOOFING) || 0);
    setStat('statActiveIps', stats.activeSourceIps || 0);

    const rateEl = document.getElementById('statTrafficRate');
    if (rateEl) rateEl.textContent = `${stats.packetsPerSecond ?? 0}`;

    const captureEl = document.getElementById('statCaptureStatus');
    if (captureEl) captureEl.textContent = stats.running ? 'Actif' : 'Arrêté';
    const captureIcon = document.getElementById('statCaptureIcon');
    if (captureIcon) {
      captureIcon.className = 'stat-icon ' + (stats.running ? 'icon-green' : 'icon-red');
    }
  }

  function renderCharts(stats, recentAlerts) {
    // --- Répartition des types d'attaque (doughnut) ---
    const byType = stats.alertsByType || {};
    const typeLabels = Object.keys(byType);
    if (typeLabels.length) {
      Charts.doughnutChart('chartAlertsByType', typeLabels, Object.values(byType),
        typeLabels.map(t => t === 'SYN_FLOOD' || t === 'ARP_SPOOFING' ? '#ef4444' : '#f59e0b'));
    }

    // --- Top IP suspectes (barres horizontales) ---
    const topIps = stats.topSuspiciousIps || {};
    const ipLabels = Object.keys(topIps);
    if (ipLabels.length) {
      Charts.horizontalBarChart('chartTopIps', ipLabels, Object.values(topIps), '#3b82f6');
    }

    // --- Évolution des alertes dans le temps (ligne), bucket par minute ---
    const buckets = bucketAlertsByMinute(recentAlerts);
    Charts.lineChart('chartAlertsEvolution', buckets.labels, buckets.counts, '#ef4444');
  }

  /** Regroupe les alertes par minute d'horodatage pour tracer une courbe d'évolution réelle. */
  function bucketAlertsByMinute(alerts) {
    if (!alerts.length) return { labels: [], counts: [] };
    const sorted = [...alerts].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
    const counts = new Map();
    sorted.forEach(a => {
      const d = new Date(a.timestamp);
      const key = `${d.getHours().toString().padStart(2, '0')}:${d.getMinutes().toString().padStart(2, '0')}`;
      counts.set(key, (counts.get(key) || 0) + 1);
    });
    return { labels: [...counts.keys()], counts: [...counts.values()] };
  }

  function renderRecentAlertsTable(alerts) {
    const tbody = document.getElementById('recentAlertsBody');
    if (!tbody) return;
    if (!alerts.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><i class="fa-solid fa-shield"></i><p>Aucune alerte récente</p></td></tr>`;
      return;
    }
    tbody.innerHTML = alerts.map(a => `
      <tr class="fade-in">
        <td><span class="sev-badge sev-${a.severity}">${a.severity}</span></td>
        <td>${Utils.escapeHtml(a.attackType)}</td>
        <td class="ip-cell">${Utils.escapeHtml(a.sourceIp || '-')}</td>
        <td class="ip-cell">${Utils.escapeHtml(a.destinationIp || '-')}</td>
        <td class="text-muted">${Utils.formatTime(a.timestamp)}</td>
      </tr>`).join('');
  }

  function showEmptyState(message) {
    const el = document.getElementById('dashboardErrorBanner');
    if (el) {
      el.style.display = 'flex';
      el.querySelector('span').textContent = message || 'Backend injoignable.';
    }
  }
  function hideEmptyState() {
    const el = document.getElementById('dashboardErrorBanner');
    if (el) el.style.display = 'none';
  }

  window.addEventListener('jnids:refresh', refresh);
  document.addEventListener('DOMContentLoaded', () => {
    refresh();
    setInterval(refresh, REFRESH_MS);
  });
})();
