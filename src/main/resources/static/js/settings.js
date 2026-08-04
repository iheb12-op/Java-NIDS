/**
 * settings.js — logique propre à pages/settings.html
 *
 * Deux catégories bien distinctes de réglages, à ne pas confondre :
 * 1. Seuils de détection (portScan*, synFlood*) : vivent côté BACKEND
 *    (en mémoire dans les Detector Java), lus/écrits via
 *    /api/settings/thresholds. Ils affectent la détection pour TOUS les
 *    utilisateurs connectés au dashboard, pas seulement ce navigateur.
 * 2. Préférences d'affichage (intervalle de rafraîchissement, URL API) :
 *    vivent uniquement dans le localStorage de CE navigateur et ne
 *    touchent jamais le backend.
 */

(() => {

  const PREFS_KEY_REFRESH = 'jnids.refreshIntervalMs';

  /** Bascule un interrupteur .toggle-switch (div) et renvoie son nouvel état. */
  function toggle(el) {
    const on = el.classList.toggle('on');
    el.setAttribute('aria-checked', String(on));
    return on;
  }
  function setToggle(el, on) {
    el.classList.toggle('on', !!on);
    el.setAttribute('aria-checked', String(!!on));
  }
  function isOn(el) {
    return el.classList.contains('on');
  }

  function wireToggle(el) {
    el.addEventListener('click', () => toggle(el));
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(el); }
    });
  }

  async function loadThresholds() {
    const banner = document.getElementById('settingsErrorBanner');
    try {
      const t = await Api.getThresholds();
      banner.style.display = 'none';

      setToggle(document.getElementById('portScanEnabledToggle'), t.portScanEnabled);
      document.getElementById('portScanThreshold').value = t.portScanThreshold;
      document.getElementById('portScanWindow').value = t.portScanWindowSeconds;

      setToggle(document.getElementById('synFloodEnabledToggle'), t.synFloodEnabled);
      document.getElementById('synFloodThreshold').value = t.synFloodThreshold;
      document.getElementById('synFloodWindow').value = t.synFloodWindowSeconds;
    } catch (e) {
      banner.style.display = 'flex';
      Utils.showToast('Backend injoignable', 'Impossible de charger les seuils actuels.', 'critical');
    }
  }

  async function saveThresholds() {
    const payload = {
      portScanEnabled: isOn(document.getElementById('portScanEnabledToggle')),
      portScanThreshold: Number(document.getElementById('portScanThreshold').value),
      portScanWindowSeconds: Number(document.getElementById('portScanWindow').value),
      synFloodEnabled: isOn(document.getElementById('synFloodEnabledToggle')),
      synFloodThreshold: Number(document.getElementById('synFloodThreshold').value),
      synFloodWindowSeconds: Number(document.getElementById('synFloodWindow').value)
    };
    try {
      await Api.updateThresholds(payload);
      Utils.showToast('Seuils mis à jour', 'La détection utilise désormais ces valeurs.', 'success');
    } catch (e) {
      Utils.showToast("Échec de l'enregistrement", e.message, 'critical');
    }
  }

  function loadPrefs() {
    document.getElementById('refreshInterval').value = localStorage.getItem(PREFS_KEY_REFRESH) || 5000;
    document.getElementById('apiBaseUrl').value = Api.getBaseUrl();
  }

  function savePrefs() {
    const ms = Number(document.getElementById('refreshInterval').value) || 5000;
    localStorage.setItem(PREFS_KEY_REFRESH, ms);
    Api.setBaseUrl(document.getElementById('apiBaseUrl').value.trim());
    Utils.showToast('Préférences enregistrées', 'Recharge une page pour appliquer la nouvelle URL API.', 'success');
  }

  async function downloadLogs() {
    try {
      const alerts = await Api.getAlerts({ limit: 1000, fromDatabase: true });
      Utils.exportToJson(`jnids-alerts-${Date.now()}.json`, alerts);
    } catch (e) {
      Utils.showToast('Export impossible', e.message, 'critical');
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    [document.getElementById('portScanEnabledToggle'), document.getElementById('synFloodEnabledToggle')]
      .forEach(wireToggle);

    loadThresholds();
    loadPrefs();

    document.getElementById('saveSettingsBtn').addEventListener('click', saveThresholds);
    document.getElementById('resetSettingsBtn').addEventListener('click', loadThresholds);
    document.getElementById('savePrefsBtn').addEventListener('click', savePrefs);
    document.getElementById('downloadLogsBtn').addEventListener('click', downloadLogs);
  });
})();
