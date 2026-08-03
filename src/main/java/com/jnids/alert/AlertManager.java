package com.jnids.alert;

import com.jnids.database.DatabaseManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * AlertManager centralise le traitement de toute alerte produite par le
 * DetectionEngine. Dans un vrai SOC, ce composant correspondrait au
 * "sink" qui route les événements de sécurité vers plusieurs destinations
 * (console, fichier de log, SIEM, base de données, email/Slack...).
 *
 * Ici, à chaque alerte :
 *  1. On l'affiche en console avec une couleur ANSI selon sa sévérité.
 *  2. On l'écrit dans logs/alerts.log (append), pour garder une trace même
 *     sans base de données.
 *  3. On la persiste en SQLite via DatabaseManager.
 *  4. On la garde dans un buffer en mémoire (bornés) pour que le dashboard
 *     REST puisse l'afficher rapidement sans requêter la base à chaque appel.
 */
@Component
public class AlertManager {

    private static final Logger log = LoggerFactory.getLogger(AlertManager.class);
    private static final int MAX_RECENT_ALERTS_IN_MEMORY = 200;
    private static final String LOG_FILE_PATH = "logs/alerts.log";

    // Codes ANSI pour la coloration console (fonctionne dans un terminal Linux standard)
    private static final String ANSI_RESET = "\u001B[0m";
    private static final String ANSI_YELLOW = "\u001B[33m";   // LOW
    private static final String ANSI_ORANGE = "\u001B[38;5;208m"; // MEDIUM
    private static final String ANSI_RED = "\u001B[31m";       // HIGH
    private static final String ANSI_RED_BOLD = "\u001B[1;31m"; // CRITICAL

    private final DatabaseManager databaseManager;
    private final LinkedList<Alert> recentAlerts = new LinkedList<>();
    private final AtomicLong totalAlertCount = new AtomicLong(0);

    public AlertManager(DatabaseManager databaseManager) {
        this.databaseManager = databaseManager;
    }

    /** Point d'entrée unique appelé par le DetectionEngine pour chaque alerte détectée. */
    public synchronized void raise(Alert alert) {
        Alert persisted = databaseManager.insertAlert(alert);

        totalAlertCount.incrementAndGet();
        recentAlerts.addFirst(persisted);
        if (recentAlerts.size() > MAX_RECENT_ALERTS_IN_MEMORY) {
            recentAlerts.removeLast();
        }

        printToConsole(persisted);
        appendToFile(persisted);
    }

    private void printToConsole(Alert alert) {
        String color = switch (alert.severity()) {
            case LOW -> ANSI_YELLOW;
            case MEDIUM -> ANSI_ORANGE;
            case HIGH -> ANSI_RED;
            case CRITICAL -> ANSI_RED_BOLD;
        };
        String time = DateTimeFormatter.ofPattern("HH:mm:ss")
                .withZone(java.time.ZoneId.systemDefault())
                .format(alert.timestamp());

        System.out.println(color + String.format(
                "[%s] Attack: %s | Source: %s | Dest: %s | Time: %s | %s",
                alert.severity(), alert.attackType(),
                alert.sourceIp(), alert.destinationIp() != null ? alert.destinationIp() : "-",
                time, alert.details()
        ) + ANSI_RESET);
    }

    private void appendToFile(Alert alert) {
        try (PrintWriter writer = new PrintWriter(new FileWriter(LOG_FILE_PATH, true))) {
            writer.printf("[%s] %s | type=%s src=%s dst=%s | %s%n",
                    alert.timestamp(), alert.severity(), alert.attackType(),
                    alert.sourceIp(), alert.destinationIp(), alert.details());
        } catch (IOException e) {
            log.warn("Impossible d'écrire dans le fichier de log d'alertes: {}", e.getMessage());
        }
    }

    public synchronized List<Alert> getRecentAlerts(int limit) {
        int n = Math.min(limit, recentAlerts.size());
        return Collections.unmodifiableList(new LinkedList<>(recentAlerts.subList(0, n)));
    }

    public long getTotalAlertCount() {
        return totalAlertCount.get();
    }
}
