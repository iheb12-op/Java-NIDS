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
public class SynFloodDetector implements Detector {

    @Value("${jnids.detection.syn-flood.enabled:true}")
    private boolean enabled;

    @Value("${jnids.detection.syn-flood.syn-count-threshold:100}")
    private int synThreshold;

    @Value("${jnids.detection.syn-flood.window-seconds:10}")
    private int windowSeconds;

    @Value("${jnids.detection.syn-flood.cooldown-seconds:30}")
    private int cooldownSeconds;

    private final Map<String, Instant> lastAlertBySourceIp = new ConcurrentHashMap<>();

    @Override
    public String name() {
        return "SYN_FLOOD";
    }

    public int getSynThreshold() { return synThreshold; }
    public void setSynThreshold(int synThreshold) { this.synThreshold = synThreshold; }
    public int getWindowSeconds() { return windowSeconds; }
    public void setWindowSeconds(int windowSeconds) { this.windowSeconds = windowSeconds; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    @Override
    public Optional<Alert> evaluate(PacketEvent event, TrafficAnalyzer analyzer) {
        if (!enabled) return Optional.empty();
        if (!"TCP".equals(event.protocol()) || !event.synFlag() || event.ackFlag()) {
            return Optional.empty(); // on ne s'intéresse qu'aux SYN "purs"
        }

        String sourceIp = event.sourceIp();
        if (sourceIp == null) return Optional.empty();

        long synCount = analyzer.countSynWithoutAck(sourceIp, windowSeconds);
        if (synCount < synThreshold) {
            return Optional.empty();
        }

        Instant lastAlert = lastAlertBySourceIp.get(sourceIp);
        if (lastAlert != null && lastAlert.plusSeconds(cooldownSeconds).isAfter(Instant.now())) {
            return Optional.empty();
        }
        lastAlertBySourceIp.put(sourceIp, Instant.now());

        long synAckCount = analyzer.countSynAck(sourceIp, windowSeconds);
        String details = String.format(
                "%d paquets SYN sans ACK en %ds (seuil: %d, SYN/ACK complets observés: %d)",
                synCount, windowSeconds, synThreshold, synAckCount
        );

        return Optional.of(Alert.of(name(), sourceIp, event.destIp(), Severity.CRITICAL, details));
    }
}
