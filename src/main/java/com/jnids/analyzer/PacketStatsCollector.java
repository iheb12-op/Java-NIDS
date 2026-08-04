package com.jnids.analyzer;

import com.jnids.capture.PacketCaptureService;
import com.jnids.capture.PacketEventListener;
import com.jnids.parser.PacketEvent;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * PacketStatsCollector alimente le dashboard avec des métriques de trafic
 * agrégées, complémentaires à celles de TrafficAnalyzer (qui sert la
 * détection). Séparé de TrafficAnalyzer par principe de responsabilité
 * unique : l'un existe pour détecter des attaques, l'autre pour informer
 * un humain sur l'état général du réseau.
 *
 * Toutes les valeurs exposées ici sont calculées à partir du trafic
 * RÉELLEMENT capturé — rien n'est simulé côté backend. Le frontend peut
 * donc les afficher telles quelles sans mention "donnée simulée".
 */
@Component
public class PacketStatsCollector implements PacketEventListener {

    private final PacketCaptureService captureService;

    // Compteur de paquets par protocole depuis le début de la capture
    private final Map<String, AtomicLong> packetsByProtocol = new ConcurrentHashMap<>();

    // Compteur de paquets par IP source depuis le début de la capture (pour "Top Talkers")
    private final Map<String, AtomicLong> packetsBySourceIp = new ConcurrentHashMap<>();

    // Compteur par port de destination (TCP/UDP) depuis le début de la capture
    private final Map<Integer, AtomicLong> packetsByDestPort = new ConcurrentHashMap<>();

    // Horodatages des paquets des 60 dernières secondes, pour calculer un débit (paquets/s)
    private final ConcurrentLinkedDeque<Instant> recentTimestamps = new ConcurrentLinkedDeque<>();
    private static final int RATE_WINDOW_SECONDS = 60;

    public PacketStatsCollector(PacketCaptureService captureService) {
        this.captureService = captureService;
    }

    @PostConstruct
    public void register() {
        captureService.addListener(this);
    }

    @Override
    public void onPacket(PacketEvent event) {
        packetsByProtocol
                .computeIfAbsent(event.protocol(), p -> new AtomicLong(0))
                .incrementAndGet();

        if (event.sourceIp() != null) {
            packetsBySourceIp
                    .computeIfAbsent(event.sourceIp(), ip -> new AtomicLong(0))
                    .incrementAndGet();
        }

        if (event.destPort() != null) {
            packetsByDestPort
                    .computeIfAbsent(event.destPort(), p -> new AtomicLong(0))
                    .incrementAndGet();
        }

        Instant now = Instant.now();
        recentTimestamps.addLast(now);
        Instant cutoff = now.minusSeconds(RATE_WINDOW_SECONDS);
        while (!recentTimestamps.isEmpty() && recentTimestamps.peekFirst().isBefore(cutoff)) {
            recentTimestamps.pollFirst();
        }
    }

    /** Répartition du trafic capturé par protocole, triée par volume décroissant. */
    public Map<String, Long> getPacketsByProtocol() {
        Map<String, Long> result = new LinkedHashMap<>();
        packetsByProtocol.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
                .forEach(e -> result.put(e.getKey(), e.getValue().get()));
        return result;
    }

    /** Top N des IP sources par volume total de paquets capturés (données réelles, "Top Talkers"). */
    public Map<String, Long> getTopActiveIps(int limit) {
        Map<String, Long> result = new LinkedHashMap<>();
        packetsBySourceIp.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
                .limit(limit)
                .forEach(e -> result.put(e.getKey(), e.getValue().get()));
        return result;
    }

    /** Top N des ports de destination les plus contactés (données réelles). */
    public Map<Integer, Long> getTopDestinationPorts(int limit) {
        Map<Integer, Long> result = new LinkedHashMap<>();
        packetsByDestPort.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
                .limit(limit)
                .forEach(e -> result.put(e.getKey(), e.getValue().get()));
        return result;
    }

    /** Débit instantané approximatif, en paquets par seconde, sur la dernière minute. */
    public double getPacketsPerSecond() {
        int count = recentTimestamps.size();
        return count == 0 ? 0.0 : Math.round((count / (double) RATE_WINDOW_SECONDS) * 100.0) / 100.0;
    }
}
