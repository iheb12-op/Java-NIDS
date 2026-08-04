/**
 * api.js — point d'accès UNIQUE à l'API REST du backend Spring Boot.
 * Aucun autre fichier JS ne doit appeler fetch() directement : ça permet de
 * changer l'URL de base (page Settings) ou la gestion d'erreurs en un seul
 * endroit.
 */

const Api = (() => {

  function getBaseUrl() {
    return localStorage.getItem('jnids.apiBaseUrl') || '';
  }

  function setBaseUrl(url) {
    localStorage.setItem('jnids.apiBaseUrl', url || '');
  }

  async function request(path, options = {}) {
    const url = getBaseUrl() + path;
    try {
      const res = await fetch(url, {
        headers: { 'Content-Type': 'application/json' },
        ...options
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `Erreur HTTP ${res.status}`);
      }
      return await res.json();
    } catch (err) {
      // Erreur réseau (backend éteint, mauvaise URL...) : on la relance
      // pour que l'appelant décide comment l'afficher (page vide, toast...).
      throw err;
    }
  }

  return {
    getBaseUrl,
    setBaseUrl,

    // --- Capture ---
    listInterfaces: () => request('/api/capture/interfaces'),
    startCapture: (interfaceName) => request('/api/capture/start', {
      method: 'POST', body: JSON.stringify({ interfaceName })
    }),
    stopCapture: () => request('/api/capture/stop', { method: 'POST' }),
    captureStatus: () => request('/api/capture/status'),

    // --- Alertes ---
    getAlerts: (params = {}) => {
      const qs = new URLSearchParams(params).toString();
      return request(`/api/alerts${qs ? '?' + qs : ''}`);
    },

    // --- Statistiques ---
    getStatistics: () => request('/api/statistics'),

    // --- Réglages ---
    getThresholds: () => request('/api/settings/thresholds'),
    updateThresholds: (payload) => request('/api/settings/thresholds', {
      method: 'POST', body: JSON.stringify(payload)
    })
  };
})();
