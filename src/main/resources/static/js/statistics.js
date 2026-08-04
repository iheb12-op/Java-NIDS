/**
 * statistics.js — logique propre à pages/statistics.html
 * Toutes les données affichées sont calculées à partir de vraies alertes
 * et de vrais compteurs backend — la heatmap horaire agrège les
 * horodatages réels des alertes en base, elle n'est pas simulée.
 */

(() => {

  async function refresh() {
    try {
      const [stats, alerts] = await Promise.all([
        Api.getStatistics(),
        Api.getAlerts({ limit: 1000, fromDatabase: true })
      ]);
      renderTopIps(stats.topActiveIps || {});
      renderTopPorts(stats.topDestinationPorts || {});
      renderTopProtocols(stats.packetsByProtocol || {});
      renderAttacksEvolution(alerts);
      renderHeatmap(alerts);
      renderMeanTimeBetweenAlerts(alerts);
      renderAttacksPerHourChart(alerts);
    } catch (e) {
      Utils.showToast('Erreur', 'Impossible de charger les statistiques.', 'critical');
    }
  }

  function renderTopIps(topIps) {
    const entries = Object.entries(topIps).slice(0, 10);
    const container = document.getElementById('statTopIps');
    if (!entries.length) { container.innerHTML = emptyKv(); return; }
    container.innerHTML = entries.map(([ip, count]) => kvRow(ip, count, '#3b82f6')).join('');
  }

  function renderTopPorts(topPorts) {
    const entries = Object.entries(topPorts).slice(0, 10);
    const container = document.getElementById('statTopPorts');
    if (!entries.length) { container.innerHTML = emptyKv(); return; }
    container.innerHTML = entries.map(([port, count]) => kvRow(`Port ${port}`, count, '#22c55e')).join('');
  }

  function renderTopProtocols(byProto) {
    const entries = Object.entries(byProto);
    const container = document.getElementById('statTopProtocols');
    if (!entries.length) { container.innerHTML = emptyKv(); return; }
    container.innerHTML = entries.map(([proto, count]) => kvRow(proto, count, Utils.protocolColor(proto))).join('');
  }

  function kvRow(label, value, color) {
    return `<div class="kv-row"><span class="kv-key"><span class="kv-dot" style="background:${color}"></span>${Utils.escapeHtml(String(label))}</span><span class="kv-val">${Utils.formatNumber(value)}</span></div>`;
  }
  function emptyKv() {
    return '<p class="text-muted" style="font-size:12.5px;">Aucune donnée pour le moment.</p>';
  }

  function renderAttacksEvolution(alerts) {
    if (!alerts.length) return;
    const sorted = [...alerts].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
    const byDay = new Map();
    sorted.forEach(a => {
      const key = Utils.formatDate(a.timestamp);
      byDay.set(key, (byDay.get(key) || 0) + 1);
    });
    Charts.lineChart('chartAttacksEvolution', [...byDay.keys()], [...byDay.values()], '#ef4444');
  }

  function renderAttacksPerHourChart(alerts) {
    const perHour = new Array(24).fill(0);
    alerts.forEach(a => perHour[new Date(a.timestamp).getHours()]++);
    Charts.barChart('chartAttacksPerHour',
      perHour.map((_, h) => `${h}h`),
      perHour,
      perHour.map(v => v > 0 ? '#ef4444' : '#334155'));
  }

  /** Heatmap 24h : intensité réelle basée sur le nombre d'alertes par heure. */
  function renderHeatmap(alerts) {
    const perHour = new Array(24).fill(0);
    alerts.forEach(a => perHour[new Date(a.timestamp).getHours()]++);
    const max = Math.max(...perHour, 1);

    const grid = document.getElementById('heatmapGrid');
    grid.innerHTML = perHour.map((count, h) => {
      const level = count === 0 ? 0 : Math.min(4, Math.ceil((count / max) * 4));
      return `<div class="heatmap-cell" data-level="${level}" title="${h}h — ${count} alerte(s)"></div>`;
    }).join('');

    const labels = document.getElementById('heatmapLabels');
    labels.innerHTML = perHour.map((_, h) => h % 3 === 0 ? `<span>${h}h</span>` : '<span></span>').join('');
  }

  function renderMeanTimeBetweenAlerts(alerts) {
    const el = document.getElementById('statMeanTimeBetween');
    if (alerts.length < 2) { el.textContent = '—'; return; }
    const sorted = [...alerts].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
    let totalMs = 0;
    for (let i = 1; i < sorted.length; i++) {
      totalMs += new Date(sorted[i].timestamp) - new Date(sorted[i - 1].timestamp);
    }
    const avgSeconds = Math.round((totalMs / (sorted.length - 1)) / 1000);
    el.textContent = avgSeconds < 60 ? `${avgSeconds}s` : `${Math.round(avgSeconds / 60)} min`;
  }

  window.addEventListener('jnids:refresh', refresh);
  document.addEventListener('DOMContentLoaded', () => {
    refresh();
    setInterval(refresh, 8000);
  });
})();
