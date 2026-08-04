package com.jnids.web;

import com.jnids.alert.Alert;
import com.jnids.alert.AlertManager;
import com.jnids.alert.Severity;
import com.jnids.analyzer.PacketStatsCollector;
import com.jnids.analyzer.TrafficAnalyzer;
import com.jnids.capture.PacketCaptureService;
import com.jnids.database.DatabaseManager;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Expose les endpoints consommés par le dashboard SOC :
 *   GET /api/alerts        -> liste des alertes (récentes en mémoire, ou historique complet en base)
 *   GET /api/statistics     -> compteurs globaux (paquets, alertes, IP suspectes...)
 */
@RestController
@RequestMapping("/api")
public class AlertController {

    private final AlertManager alertManager;
    private final DatabaseManager databaseManager;
    private final PacketCaptureService captureService;
    private final TrafficAnalyzer trafficAnalyzer;
    private final PacketStatsCollector packetStatsCollector;

    public AlertController(AlertManager alertManager,
                            DatabaseManager databaseManager,
                            PacketCaptureService captureService,
                            TrafficAnalyzer trafficAnalyzer,
                            PacketStatsCollector packetStatsCollector) {
        this.alertManager = alertManager;
        this.databaseManager = databaseManager;
        this.captureService = captureService;
        this.trafficAnalyzer = trafficAnalyzer;
        this.packetStatsCollector = packetStatsCollector;
    }

    @GetMapping("/alerts")
    public ResponseEntity<List<Alert>> getAlerts(
            @RequestParam(defaultValue = "50") int limit,
            @RequestParam(required = false) String attackType,
            @RequestParam(required = false) String sourceIp,
            @RequestParam(required = false) String severity,
            @RequestParam(defaultValue = "false") boolean fromDatabase) {

        if (fromDatabase || attackType != null || sourceIp != null || severity != null) {
            Severity sev = severity != null ? Severity.valueOf(severity.toUpperCase()) : null;
            return ResponseEntity.ok(databaseManager.searchAlerts(attackType, sourceIp, sev, limit));
        }
        return ResponseEntity.ok(alertManager.getRecentAlerts(limit));
    }

    @GetMapping("/statistics")
    public ResponseEntity<Map<String, Object>> getStatistics() {
        List<Alert> recent = alertManager.getRecentAlerts(200);

        Map<String, Long> alertsByType = recent.stream()
                .collect(Collectors.groupingBy(Alert::attackType, Collectors.counting()));

        Map<String, Long> topSuspiciousIps = recent.stream()
                .filter(a -> a.sourceIp() != null)
                .collect(Collectors.groupingBy(Alert::sourceIp, Collectors.counting()))
                .entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(10)
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue,
                        (a, b) -> a, LinkedHashMap::new));

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("running", captureService.isRunning());
        stats.put("currentInterface", captureService.getCurrentInterface());
        stats.put("totalPacketsCaptured", captureService.getPacketCount());
        stats.put("totalAlertsAllTime", databaseManager.countAlerts());
        stats.put("alertsInMemory", recent.size());
        stats.put("alertsByType", alertsByType);
        stats.put("topSuspiciousIps", topSuspiciousIps);
        stats.put("activeSourceIps", trafficAnalyzer.getActiveSourceIps().size());
        stats.put("packetsByProtocol", packetStatsCollector.getPacketsByProtocol());
        stats.put("packetsPerSecond", packetStatsCollector.getPacketsPerSecond());
        stats.put("topActiveIps", packetStatsCollector.getTopActiveIps(10));
        stats.put("topDestinationPorts", packetStatsCollector.getTopDestinationPorts(10));

        return ResponseEntity.ok(stats);
    }
}
