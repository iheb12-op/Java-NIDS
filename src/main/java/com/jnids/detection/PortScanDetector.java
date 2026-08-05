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
public class PortScanDetector implements Detector {

    @Value("${jnids.detection.port-scan.enabled:true}")
    private boolean enabled;

    @Value("${jnids.detection.port-scan.distinct-ports-threshold:20}")
    private int portsThreshold;

    @Value("${jnids.detection.port-scan.window-seconds:10}")
    private int windowSeconds;

    @Value("${jnids.detection.port-scan.cooldown-seconds:30}")
    private int cooldownSeconds;

    private final Map<String, Instant> lastAlertBySourceIp = new ConcurrentHashMap<>();

    @Override
    public String name() {
        return "PORT_SCAN";
    }

    public int getPortsThreshold() { return portsThreshold; }
    public void setPortsThreshold(int portsThreshold) { this.portsThreshold = portsThreshold; }
    public int getWindowSeconds() { return windowSeconds; }
    public void setWindowSeconds(int windowSeconds) { this.windowSeconds = windowSeconds; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    @Override
    public Optional<Alert> evaluate(PacketEvent event, TrafficAnalyzer analyzer) {
        if (!enabled) return Optional.empty();
        if (!"TCP".equals(event.protocol()) && !"UDP".equals(event.protocol())) {
            return Optional.empty();
        }

        String sourceIp = event.sourceIp();
        if (sourceIp == null) return Optional.empty();

        int distinctPorts = analyzer.distinctDestPorts(sourceIp, windowSeconds);
        if (distinctPorts < portsThreshold) {
            return Optional.empty();
        }

        Instant lastAlert = lastAlertBySourceIp.get(sourceIp);
        if (lastAlert != null && lastAlert.plusSeconds(cooldownSeconds).isAfter(Instant.now())) {
            return Optional.empty(); // encore en cooldown, on n'alerte pas à nouveau
        }
        lastAlertBySourceIp.put(sourceIp, Instant.now());

        String details = String.format(
                "%d ports distincts contactés en %ds (seuil: %d)",
                distinctPorts, windowSeconds, portsThreshold
        );

        return Optional.of(Alert.of(name(), sourceIp, event.destIp(), Severity.HIGH, details));
    }
}
