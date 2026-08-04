package com.jnids.detection;

import com.jnids.alert.Alert;
import com.jnids.analyzer.TrafficAnalyzer;
import com.jnids.parser.PacketEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests unitaires : on instancie le detector directement (pas de contexte
 * Spring nécessaire), et on force les seuils via ReflectionTestUtils
 * puisqu'ils sont normalement injectés par @Value depuis application.yml.
 */
class PortScanDetectorTest {

    private PortScanDetector detector;
    private TrafficAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        detector = new PortScanDetector();
        ReflectionTestUtils.setField(detector, "enabled", true);
        ReflectionTestUtils.setField(detector, "portsThreshold", 5);
        ReflectionTestUtils.setField(detector, "windowSeconds", 10);
        ReflectionTestUtils.setField(detector, "cooldownSeconds", 30);

        analyzer = new TrafficAnalyzer();
        ReflectionTestUtils.setField(analyzer, "windowSeconds", 10);
    }

    private PacketEvent tcpPacket(String srcIp, int destPort) {
        return new PacketEvent(Instant.now(), "aa:bb", "cc:dd", srcIp, "10.0.0.1",
                "TCP", 51000, destPort, true, false, 60, null, null);
    }

    @Test
    void shouldNotAlertBelowThreshold() {
        String attacker = "192.168.1.50";
        for (int port = 1; port <= 4; port++) {
            PacketEvent event = tcpPacket(attacker, port);
            analyzer.record(event);
            Optional<Alert> alert = detector.evaluate(event, analyzer);
            assertTrue(alert.isEmpty(), "Ne doit pas alerter avant le seuil");
        }
    }

    @Test
    void shouldAlertWhenThresholdReached() {
        String attacker = "192.168.1.50";
        Optional<Alert> firstAlert = Optional.empty();
        for (int port = 1; port <= 6; port++) {
            PacketEvent event = tcpPacket(attacker, port);
            analyzer.record(event);
            Optional<Alert> alert = detector.evaluate(event, analyzer);
            // On garde la PREMIÈRE alerte déclenchée : les suivantes, sur la
            // même IP, sont volontairement bloquées par le cooldown anti-spam
            // (comportement voulu en production, cf. PortScanDetector).
            if (firstAlert.isEmpty() && alert.isPresent()) {
                firstAlert = alert;
            }
        }
        assertTrue(firstAlert.isPresent(), "Doit alerter une fois le seuil de ports distincts atteint");
        assertEquals("PORT_SCAN", firstAlert.get().attackType());
        assertEquals(attacker, firstAlert.get().sourceIp());
    }

    @Test
    void shouldRespectCooldownAndNotDuplicateAlerts() {
        String attacker = "192.168.1.60";
        int alertCount = 0;
        for (int port = 1; port <= 20; port++) {
            PacketEvent event = tcpPacket(attacker, port);
            analyzer.record(event);
            if (detector.evaluate(event, analyzer).isPresent()) {
                alertCount++;
            }
        }
        assertEquals(1, alertCount, "Le cooldown doit empêcher les alertes en doublon");
    }
}
