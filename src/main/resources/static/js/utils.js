/**
 * utils.js — fonctions transverses utilisées par toutes les pages.
 * Aucune dépendance sur les autres modules JS (doit rester chargé en premier).
 */

const Utils = (() => {

  /** Formatte un nombre avec séparateur de milliers (locale FR). */
  function formatNumber(n) {
    return Number(n || 0).toLocaleString('fr-FR');
  }

  /** Formatte un ISO timestamp en heure locale lisible (HH:MM:SS). */
  function formatTime(isoString) {
    if (!isoString) return '-';
    return new Date(isoString).toLocaleTimeString('fr-FR');
  }

  /** Formatte un ISO timestamp en date courte (JJ/MM). */
  function formatDate(isoString) {
    if (!isoString) return '-';
    return new Date(isoString).toLocaleDateString('fr-FR');
  }

  /** Anime un compteur numérique de 0 (ou de sa valeur actuelle) vers `target`. */
  function animateCount(el, target, durationMs = 700) {
    const start = Number(el.dataset.rawValue || 0);
    const diff = target - start;
    if (diff === 0) { el.textContent = formatNumber(target); return; }
    const startTime = performance.now();
    function step(now) {
      const progress = Math.min((now - startTime) / durationMs, 1);
      const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
      const value = Math.round(start + diff * eased);
      el.textContent = formatNumber(value);
      if (progress < 1) {
        requestAnimationFrame(step);
      } else {
        el.dataset.rawValue = target;
      }
    }
    requestAnimationFrame(step);
  }

  /** Limite la fréquence d'appel d'une fonction (utilisé pour la recherche). */
  function debounce(fn, delayMs = 250) {
    let timer;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), delayMs);
    };
  }

  /** Échappe du texte pour une insertion sûre dans innerHTML (anti-XSS basique). */
  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  /** Affiche un toast en bas à droite. type: 'info' | 'success' | 'critical'. */
  function showToast(title, message, type = 'info') {
    let stack = document.querySelector('.toast-stack');
    if (!stack) {
      stack = document.createElement('div');
      stack.className = 'toast-stack';
      document.body.appendChild(stack);
    }
    const icon = type === 'critical' ? 'fa-triangle-exclamation'
      : type === 'success' ? 'fa-circle-check' : 'fa-circle-info';
    const toast = document.createElement('div');
    toast.className = `toast ${type === 'critical' ? 'toast-critical' : type === 'success' ? 'toast-success' : ''}`;
    toast.innerHTML = `
      <i class="fa-solid ${icon}"></i>
      <div>
        <div class="toast-title">${escapeHtml(title)}</div>
        <div class="toast-msg">${escapeHtml(message)}</div>
      </div>`;
    stack.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateX(16px)';
      setTimeout(() => toast.remove(), 250);
    }, 4500);
  }

  /** Déclenche le téléchargement d'un fichier texte côté navigateur. */
  function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  /** Exporte un tableau d'objets JS en fichier CSV. */
  function exportToCsv(filename, rows) {
    if (!rows || !rows.length) { showToast('Export impossible', 'Aucune donnée à exporter.', 'info'); return; }
    const headers = Object.keys(rows[0]);
    const lines = [headers.join(',')];
    rows.forEach(row => {
      lines.push(headers.map(h => `"${String(row[h] ?? '').replace(/"/g, '""')}"`).join(','));
    });
    downloadFile(filename, lines.join('\n'), 'text/csv;charset=utf-8;');
  }

  /** Exporte un tableau d'objets JS en fichier JSON. */
  function exportToJson(filename, rows) {
    if (!rows || !rows.length) { showToast('Export impossible', 'Aucune donnée à exporter.', 'info'); return; }
    downloadFile(filename, JSON.stringify(rows, null, 2), 'application/json;charset=utf-8;');
  }

  /** Couleur associée à une sévérité (utilisée dans les graphiques Chart.js). */
  function severityColor(sev) {
    return { LOW: '#f59e0b', MEDIUM: '#f59e0b', HIGH: '#ef4444', CRITICAL: '#ef4444' }[sev] || '#3b82f6';
  }

  /** Couleur associée à un protocole réseau (cohérente avec dashboard.css). */
  function protocolColor(proto) {
    return { TCP: '#3b82f6', UDP: '#22c55e', ARP: '#f59e0b', ICMP: '#c084fc' }[proto] || '#64748b';
  }

  return {
    formatNumber, formatTime, formatDate, animateCount, debounce,
    escapeHtml, showToast, downloadFile, exportToCsv, exportToJson,
    severityColor, protocolColor
  };
})();
