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

/**
 * === Détection de SYN Flood ===
 *
 * Rappel du three-way handshake TCP normal :
 *   Client --SYN-->        Serveur
 *   Client <--SYN,ACK--     Serveur
 *   Client --ACK-->        Serveur   (connexion établie)
 *
 * Un SYN Flood (déni de service, MITRE ATT&CK: T1499) consiste à envoyer une
 * quantité massive de paquets SYN, souvent avec une IP source usurpée
 * (spoofée), SANS jamais compléter la poignée de main. Le serveur cible
 * alloue des ressources (une entrée dans sa table de connexions "half-open")
 * pour chaque SYN reçu, en attendant l'ACK qui ne viendra jamais -> ces
 * ressources finissent par s'épuiser, rendant le service indisponible pour
 * les vrais clients.
 *
 * Règle appliquée ici : si le nombre de paquets SYN-sans-ACK envoyés par une
 * IP source dépasse `syn-count-threshold` sur la fenêtre `window-seconds`,
 * on lève une alerte CRITICAL (un SYN flood réussi est un déni de service
 * actif, donc plus grave qu'une simple reconnaissance de type port scan).
 *
 * Note pédagogique : ce détecteur simple peut produire des faux positifs sur
 * un réseau très chargé (beaucoup de connexions légitimes simultanées). En
 * Phase 9, on pourrait affiner avec un ratio SYN/ACK plutôt qu'un seuil
 * absolu, ou du machine learning. On documente cette limite dans le README.
 */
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

    // --- Accesseurs utilisés par SettingsController pour la modification à chaud des seuils ---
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
