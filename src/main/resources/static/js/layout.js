/**
 * layout.js — injecte la sidebar et la navbar (composants partagés) dans
 * chaque page, puis pilote tout ce qui est commun à toutes les pages :
 * horloge, statut de capture, sélection d'interface, pouls réseau,
 * compteur d'alertes dans la topbar.
 *
 * Chaque page HTML doit contenir deux ancres vides :
 *   <div id="sidebarMount"></div>
 *   <div id="navbarMount"></div>
 * et déclarer `document.body.dataset.page = "dashboard"` (ou autre) pour
 * que le lien correspondant soit surligné dans la sidebar.
 */

const Layout = (() => {

  let trafficHistory = []; // historique court pour dessiner le pouls réseau

  async function mount() {
    const [sidebarHtml, navbarHtml] = await Promise.all([
      fetch('../components/sidebar.html').then(r => r.text()),
      fetch('../components/navbar.html').then(r => r.text())
    ]);
    document.getElementById('sidebarMount').innerHTML = sidebarHtml;
    document.getElementById('navbarMount').innerHTML = navbarHtml;

    highlightActiveLink();
    wireMobileToggle();
    wireClock();
    wireCaptureControls();
    wireRefreshButton();
    startPolling();
  }

  function highlightActiveLink() {
    const current = document.body.dataset.page;
    document.querySelectorAll('.nav-link').forEach(link => {
      if (link.dataset.page === current) link.classList.add('active');
    });
    const titleEl = document.getElementById('topbarPageTitle');
    if (titleEl && document.body.dataset.pageTitle) {
      titleEl.textContent = document.body.dataset.pageTitle;
    }
  }

  function wireMobileToggle() {
    const toggle = document.getElementById('sidebarToggle');
    const sidebar = document.getElementById('appSidebar');
    if (!toggle || !sidebar) return;
    toggle.addEventListener('click', () => sidebar.classList.toggle('open'));
  }

  function wireClock() {
    const clockEl = document.getElementById('topbarClock');
    if (!clockEl) return;
    function tick() {
      clockEl.textContent = new Date().toLocaleTimeString('fr-FR');
    }
    tick();
    setInterval(tick, 1000);
  }

  async function wireCaptureControls() {
    const select = document.getElementById('topbarInterfaceSelect');
    const startBtn = document.getElementById('topbarStartBtn');
    const stopBtn = document.getElementById('topbarStopBtn');

    try {
      const interfaces = await Api.listInterfaces();
      select.innerHTML = interfaces.length
        ? interfaces.map(i => {
            const addr = i.addresses && i.addresses.length ? ` (${i.addresses[0]})` : '';
            return `<option value="${Utils.escapeHtml(i.name)}">${Utils.escapeHtml(i.name.split('_').pop() || i.name)}${addr}</option>`;
          }).join('')
        : '<option value="">Aucune interface</option>';
    } catch (e) {
      select.innerHTML = '<option value="">Backend injoignable</option>';
    }

    startBtn.addEventListener('click', async () => {
      const interfaceName = select.value;
      if (!interfaceName) { Utils.showToast('Interface requise', 'Choisis une interface réseau avant de démarrer.', 'info'); return; }
      try {
        await Api.startCapture(interfaceName);
        Utils.showToast('Capture démarrée', interfaceName, 'success');
        refreshCaptureStatus();
      } catch (e) {
        Utils.showToast('Échec du démarrage', e.message, 'critical');
      }
    });

    stopBtn.addEventListener('click', async () => {
      await Api.stopCapture();
      Utils.showToast('Capture arrêtée', '', 'info');
      refreshCaptureStatus();
    });
  }

  function wireRefreshButton() {
    const btn = document.getElementById('topbarRefreshBtn');
    if (!btn) return;
    btn.addEventListener('click', () => {
      btn.querySelector('i').classList.add('fa-spin');
      window.dispatchEvent(new CustomEvent('jnids:refresh'));
      refreshCaptureStatus();
      setTimeout(() => btn.querySelector('i').classList.remove('fa-spin'), 500);
    });
  }

  async function refreshCaptureStatus() {
    try {
      const status = await Api.captureStatus();
      const pill = document.getElementById('captureStatusPill');
      const text = document.getElementById('captureStatusText');
      if (status.running) {
        pill.className = 'capture-status-pill status-running';
        text.textContent = 'En cours';
      } else {
        pill.className = 'capture-status-pill status-stopped';
        text.textContent = 'Arrêté';
      }
    } catch (e) { /* backend probablement injoignable, on ignore silencieusement */ }
  }

  async function refreshTopbarStats() {
    try {
      const stats = await Api.getStatistics();
      const alertCountEl = document.getElementById('topbarAlertCount');
      if (alertCountEl) alertCountEl.textContent = Utils.formatNumber(stats.totalAlertsAllTime);

      const pulseValueEl = document.getElementById('trafficPulseValue');
      if (pulseValueEl) pulseValueEl.textContent = `${stats.packetsPerSecond ?? 0} pkt/s`;

      trafficHistory.push(stats.packetsPerSecond || 0);
      if (trafficHistory.length > 30) trafficHistory.shift();
      drawTrafficPulse();
    } catch (e) { /* silencieux : le dashboard peut tourner sans backend actif temporairement */ }
  }

  function drawTrafficPulse() {
    const canvas = document.getElementById('trafficPulseCanvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width, h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    if (trafficHistory.length < 2) return;
    const max = Math.max(...trafficHistory, 1);
    ctx.beginPath();
    ctx.strokeStyle = '#3b82f6';
    ctx.lineWidth = 1.5;
    trafficHistory.forEach((val, i) => {
      const x = (i / (trafficHistory.length - 1)) * w;
      const y = h - (val / max) * (h - 4) - 2;
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.stroke();
  }

  function startPolling() {
    refreshCaptureStatus();
    refreshTopbarStats();
    setInterval(refreshCaptureStatus, 5000);
    setInterval(refreshTopbarStats, 3000);
  }

  return { mount };
})();

document.addEventListener('DOMContentLoaded', Layout.mount);
