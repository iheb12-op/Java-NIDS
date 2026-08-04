/**
 * charts.js — fabriques Chart.js réutilisables, thémées pour coller à la
 * palette dark mode du dashboard. Chaque fonction détruit une éventuelle
 * instance précédente sur le même canvas avant d'en recréer une (évite les
 * fuites mémoire lors du rafraîchissement périodique).
 */

const Charts = (() => {

  const instances = {};

  const gridColor = 'rgba(148, 163, 184, 0.08)';
  const tickColor = '#64748b';
  const fontFamily = "'Inter', sans-serif";

  Chart.defaults.color = tickColor;
  Chart.defaults.font.family = fontFamily;
  Chart.defaults.font.size = 11;

  function destroyIfExists(canvasId) {
    if (instances[canvasId]) {
      instances[canvasId].destroy();
      delete instances[canvasId];
    }
  }

  /** Ligne : évolution du nombre d'alertes dans le temps (par tranche). */
  function lineChart(canvasId, labels, data, color = '#3b82f6') {
    destroyIfExists(canvasId);
    const ctx = document.getElementById(canvasId).getContext('2d');
    const gradient = ctx.createLinearGradient(0, 0, 0, 220);
    gradient.addColorStop(0, color + '55');
    gradient.addColorStop(1, color + '00');

    instances[canvasId] = new Chart(ctx, {
      type: 'line',
      data: {
        labels,
        datasets: [{
          data,
          borderColor: color,
          backgroundColor: gradient,
          fill: true,
          tension: 0.35,
          pointRadius: 0,
          pointHoverRadius: 4,
          borderWidth: 2
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { maxRotation: 0 } },
          y: { grid: { color: gridColor }, beginAtZero: true, ticks: { precision: 0 } }
        }
      }
    });
    return instances[canvasId];
  }

  /** Anneau (doughnut) : répartition par catégorie (types d'attaque, protocoles...). */
  function doughnutChart(canvasId, labels, data, colors) {
    destroyIfExists(canvasId);
    const ctx = document.getElementById(canvasId).getContext('2d');
    instances[canvasId] = new Chart(ctx, {
      type: 'doughnut',
      data: { labels, datasets: [{ data, backgroundColor: colors, borderWidth: 0, hoverOffset: 6 }] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '68%',
        plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, padding: 14 } } }
      }
    });
    return instances[canvasId];
  }

  /** Barres horizontales : classements (top IP, top ports...). */
  function horizontalBarChart(canvasId, labels, data, color = '#3b82f6') {
    destroyIfExists(canvasId);
    const ctx = document.getElementById(canvasId).getContext('2d');
    instances[canvasId] = new Chart(ctx, {
      type: 'bar',
      data: { labels, datasets: [{ data, backgroundColor: color, borderRadius: 4, maxBarThickness: 18 }] },
      options: {
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { color: gridColor }, beginAtZero: true, ticks: { precision: 0 } },
          y: { grid: { display: false } }
        }
      }
    });
    return instances[canvasId];
  }

  /** Barres verticales groupées : trafic par protocole. */
  function barChart(canvasId, labels, data, colors) {
    destroyIfExists(canvasId);
    const ctx = document.getElementById(canvasId).getContext('2d');
    instances[canvasId] = new Chart(ctx, {
      type: 'bar',
      data: { labels, datasets: [{ data, backgroundColor: colors, borderRadius: 5, maxBarThickness: 40 }] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false } },
          y: { grid: { color: gridColor }, beginAtZero: true, ticks: { precision: 0 } }
        }
      }
    });
    return instances[canvasId];
  }

  return { lineChart, doughnutChart, horizontalBarChart, barChart };
})();
