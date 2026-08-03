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

class ArpSpoofDetectorTest {

    private ArpSpoofDetector detector;
    private TrafficAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        detector = new ArpSpoofDetector();
        ReflectionTestUtils.setField(detector, "enabled", true);
        ReflectionTestUtils.setField(detector, "cooldownSeconds", 30);
        analyzer = new TrafficAnalyzer();
    }

    private PacketEvent arpPacket(String senderIp, String senderMac) {
        return new PacketEvent(Instant.now(), senderMac, "ff:ff:ff:ff:ff:ff",
                senderIp, "192.168.1.255", "ARP", null, null,
                false, false, 42, senderIp, senderMac);
    }

    @Test
    void firstObservationShouldNotAlert() {
        PacketEvent event = arpPacket("192.168.1.1", "AA:AA:AA:AA:AA:AA");
        Optional<Alert> alert = detector.evaluate(event, analyzer);
        assertTrue(alert.isEmpty(), "La première observation d'une IP ne doit jamais alerter");
    }

    @Test
    void macChangeShouldTriggerCriticalAlert() {
        detector.evaluate(arpPacket("192.168.1.1", "AA:AA:AA:AA:AA:AA"), analyzer);

        PacketEvent spoofed = arpPacket("192.168.1.1", "BB:BB:BB:BB:BB:BB");
        Optional<Alert> alert = detector.evaluate(spoofed, analyzer);

        assertTrue(alert.isPresent(), "Un changement de MAC pour une IP connue doit alerter");
        assertEquals("ARP_SPOOFING", alert.get().attackType());
        assertEquals(com.jnids.alert.Severity.CRITICAL, alert.get().severity());
    }

    @Test
    void sameMacShouldNotAlert() {
        detector.evaluate(arpPacket("192.168.1.1", "AA:AA:AA:AA:AA:AA"), analyzer);
        Optional<Alert> alert = detector.evaluate(arpPacket("192.168.1.1", "AA:AA:AA:AA:AA:AA"), analyzer);
        assertTrue(alert.isEmpty(), "Aucune alerte si la MAC ne change pas");
    }
}
