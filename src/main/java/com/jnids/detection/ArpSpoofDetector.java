package com.jnids.detection;

import com.jnids.alert.Alert;
import com.jnids.alert.Severity;
import com.jnids.analyzer.TrafficAnalyzer;
import com.jnids.parser.PacketEvent;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;


@Component
public class ArpSpoofDetector implements Detector {

    @Value("${jnids.detection.arp-spoofing.enabled:true}")
    private boolean enabled;

    @Value("${jnids.detection.arp-spoofing.cooldown-seconds:30}")
    private int cooldownSeconds;

    private final Map<String, Instant> lastAlertByIp = new ConcurrentHashMap<>();

    @Override
    public String name() {
        return "ARP_SPOOFING";
    }

    @Override
    public Optional<Alert> evaluate(PacketEvent event, TrafficAnalyzer analyzer) {
        if (!enabled) return Optional.empty();
        if (!"ARP".equals(event.protocol()) || event.arpSenderIp() == null || event.arpSenderMac() == null) {
            return Optional.empty();
        }

        String ip = event.arpSenderIp();
        String newMac = event.arpSenderMac();

        String oldMac = analyzer.updateArpTableAndCheckChange(ip, newMac);
        if (oldMac == null) {
            return Optional.empty(); // pas de changement, ou première observation
        }

        Instant lastAlert = lastAlertByIp.get(ip);
        if (lastAlert != null && lastAlert.plusSeconds(cooldownSeconds).isAfter(Instant.now())) {
            return Optional.empty();
        }
        lastAlertByIp.put(ip, Instant.now());

        String details = String.format(
                "IP %s: MAC changée de %s vers %s — possible ARP spoofing",
                ip, oldMac, newMac
        );

        return Optional.of(Alert.of(name(), ip, null, Severity.CRITICAL, details));
    }
}
