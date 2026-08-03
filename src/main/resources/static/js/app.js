/**
 * Dashboard J-NIDS - logique client.
 *
 * Principe : polling simple (interrogation périodique) de l'API REST toutes
 * les 3 secondes. Pas de WebSocket en v1 pour rester simple et pédagogique ;
 * c'est documenté comme amélioration possible (Phase 9) dans le README.
 */

const REFRESH_INTERVAL_MS = 3000;

const interfaceSelect = document.getElementById('interfaceSelect');
const startBtn = document.getElementById('startBtn');
const stopBtn = document.getElementById('stopBtn');
const statusBadge = document.getElementById('statusBadge');

async function loadInterfaces() {
    try {
        const res = await fetch('/api/capture/interfaces');
        const interfaces = await res.json();
        interfaceSelect.innerHTML = '';
        if (!interfaces.length) {
            interfaceSelect.innerHTML = '<option value="">Aucune interface trouvée</option>';
            return;
        }
        interfaces.forEach(iface => {
            const opt = document.createElement('option');
            opt.value = iface.name;
            const addr = iface.addresses.length ? ` (${iface.addresses.join(', ')})` : '';
            opt.textContent = `${iface.name}${addr}`;
            interfaceSelect.appendChild(opt);
        });
    } catch (e) {
        interfaceSelect.innerHTML = '<option value="">Erreur de chargement</option>';
    }
}

async function startCapture() {
    const interfaceName = interfaceSelect.value;
    if (!interfaceName) {
        alert('Sélectionne une interface réseau.');
        return;
    }
    const res = await fetch('/api/capture/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interfaceName })
    });
    if (!res.ok) {
        const err = await res.json();
        alert('Erreur: ' + (err.error || 'inconnue') + '\n' + (err.detail || ''));
    }
    refreshAll();
}

async function stopCapture() {
    await fetch('/api/capture/stop', { method: 'POST' });
    refreshAll();
}

async function refreshStatus() {
    try {
        const res = await fetch('/api/capture/status');
        const status = await res.json();
        statusBadge.textContent = status.running ? 'EN COURS' : 'ARRÊTÉ';
        statusBadge.className = 'status-badge ' + (status.running ? 'status-running' : 'status-stopped');
        document.getElementById('kpiInterface').textContent = status.interface || '-';
    } catch (e) { /* silencieux : le serveur peut redémarrer */ }
}

function severityPill(sev) {
    return `<span class="sev-pill sev-${sev}">${sev}</span>`;
}

function formatTime(isoString) {
    const d = new Date(isoString);
    return d.toLocaleTimeString('fr-FR');
}

async function refreshStatistics() {
    try {
        const res = await fetch('/api/statistics');
        const stats = await res.json();

        document.getElementById('kpiPackets').textContent = stats.totalPacketsCaptured.toLocaleString('fr-FR');
        document.getElementById('kpiAlerts').textContent = stats.totalAlertsAllTime.toLocaleString('fr-FR');
        document.getElementById('kpiActiveIps').textContent = stats.activeSourceIps;

        const ipList = document.getElementById('suspiciousIpList');
        const ipEntries = Object.entries(stats.topSuspiciousIps || {});
        ipList.innerHTML = ipEntries.length
            ? ipEntries.map(([ip, count]) => `<li><span>${ip}</span><span>${count}</span></li>`).join('')
            : '<li class="empty-row">Aucune donnée</li>';

        const typeList = document.getElementById('alertsByTypeList');
        const typeEntries = Object.entries(stats.alertsByType || {});
        typeList.innerHTML = typeEntries.length
            ? typeEntries.map(([type, count]) => `<li><span>${type}</span><span>${count}</span></li>`).join('')
            : '<li class="empty-row">Aucune donnée</li>';
    } catch (e) { /* silencieux */ }
}

async function refreshAlerts() {
    try {
        const res = await fetch('/api/alerts?limit=30');
        const alerts = await res.json();
        const tbody = document.getElementById('alertsBody');

        if (!alerts.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Aucune alerte pour le moment</td></tr>';
            return;
        }

        tbody.innerHTML = alerts.map(a => `
            <tr>
                <td>${severityPill(a.severity)}</td>
                <td>${a.attackType}</td>
                <td>${a.sourceIp || '-'}</td>
                <td>${a.destinationIp || '-'}</td>
                <td>${formatTime(a.timestamp)}</td>
                <td>${a.details || ''}</td>
            </tr>
        `).join('');
    } catch (e) { /* silencieux */ }
}

function refreshAll() {
    refreshStatus();
    refreshStatistics();
    refreshAlerts();
}

startBtn.addEventListener('click', startCapture);
stopBtn.addEventListener('click', stopCapture);

loadInterfaces();
refreshAll();
setInterval(refreshAll, REFRESH_INTERVAL_MS);
