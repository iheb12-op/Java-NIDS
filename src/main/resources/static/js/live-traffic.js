/**
 * live-traffic.js — logique propre à pages/live-traffic.html
 *
 * IMPORTANT (honnêteté technique) : le backend actuel n'expose pas de flux
 * paquet-par-paquet (il faudrait un WebSocket ou du Server-Sent Events,
 * listés comme amélioration future dans le README). Cette page fonctionne
 * donc par POLLING toutes les 2 secondes sur /api/statistics, et affiche le
 * DELTA de paquets par protocole entre deux appels — ce sont de vraies
 * données agrégées, mises à jour au fil de l'eau, mais regroupées par
 * intervalle plutôt que paquet par paquet. Les "Top Talkers" en revanche
 * sont un classement réel et exact (calculé côté backend sur tout le
 * trafic capturé).
 */

(() => {
  const POLL_MS = 2000;
  let previousProtocolCounts = {};
  let totalPacketsSeen = 0;
  let feedRows = 0;
  const MAX_FEED_ROWS = 60;

  async function poll() {
    try {
      const stats = await Api.getStatistics();
      const currentCounts = stats.packetsByProtocol || {};

      appendFeedEntries(currentCounts);
      previousProtocolCounts = currentCounts;

      totalPacketsSeen = stats.totalPacketsCaptured || 0;
      document.getElementById('liveCounter').textContent = Utils.formatNumber(totalPacketsSeen);
      document.getElementById('liveRate').textContent = `${stats.packetsPerSecond ?? 0} pkt/s`;

      renderTopTalkers(stats.topActiveIps || {});
      renderProtocolBreakdown(currentCounts);
    } catch (e) {
      // silencieux : la page reste utilisable, juste sans nouvelles données
    }
  }

  function appendFeedEntries(currentCounts) {
    const feed = document.getElementById('liveFeed');
    const now = new Date().toLocaleTimeString('fr-FR');

    Object.keys(currentCounts).forEach(proto => {
      const delta = currentCounts[proto] - (previousProtocolCounts[proto] || 0);
      if (delta <= 0) return;

      const row = document.createElement('div');
      row.className = 'live-feed-row fade-in';
      row.innerHTML = `
        <span class="text-muted mono">${now}</span>
        <span class="proto-tag proto-${proto}">${proto}</span>
        <span class="text-secondary">+${delta} paquet(s) sur les 2 dernières secondes</span>
        <span class="text-muted mono" style="text-align:right;">Δ</span>
        <span class="text-muted mono" style="text-align:right;">live</span>`;
      feed.appendChild(row);
      feedRows++;
    });

    while (feedRows > MAX_FEED_ROWS && feed.firstChild) {
      feed.removeChild(feed.firstChild);
      feedRows--;
    }
    feed.scrollTop = feed.scrollHeight;
  }

  function renderTopTalkers(topIps) {
    const container = document.getElementById('topTalkersList');
    const entries = Object.entries(topIps);
    if (!entries.length) {
      container.innerHTML = '<p class="text-muted" style="font-size:12.5px;">Aucune donnée pour le moment — démarre la capture.</p>';
      return;
    }
    const max = Math.max(...entries.map(([, v]) => v), 1);
    container.innerHTML = entries.map(([ip, count]) => `
      <div class="top-talker-row">
        <span class="ip mono">${Utils.escapeHtml(ip)}</span>
        <div class="top-talker-bar-track"><div class="top-talker-bar-fill" style="width:${(count / max) * 100}%"></div></div>
        <span class="top-talker-count">${Utils.formatNumber(count)}</span>
      </div>`).join('');
  }

  function renderProtocolBreakdown(counts) {
    const labels = Object.keys(counts);
    if (!labels.length) return;
    Charts.barChart('chartLiveProtocols', labels, Object.values(counts),
      labels.map(Utils.protocolColor));
  }

  window.addEventListener('jnids:refresh', poll);
  document.addEventListener('DOMContentLoaded', () => {
    poll();
    setInterval(poll, POLL_MS);
  });
})();
