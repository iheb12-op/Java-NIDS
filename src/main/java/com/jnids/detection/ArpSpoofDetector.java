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
 * === Détection d'ARP Spoofing (empoisonnement ARP) ===
 *
 * Rappel théorique : ARP (Address Resolution Protocol) sert à traduire une
 * adresse IP en adresse MAC sur un réseau local. Il n'y a AUCUNE
 * authentification dans ARP : n'importe quelle machine peut répondre "je
 * suis 192.168.1.1" avec sa propre MAC. C'est cette absence de sécurité qui
 * est exploitée dans une attaque "ARP spoofing" (ou "ARP poisoning") :
 * l'attaquant envoie de fausses réponses ARP pour associer sa propre MAC à
 * l'IP d'une machine légitime (souvent la passerelle), ce qui lui permet
 * d'intercepter le trafic (attaque Man-in-the-Middle, MITRE ATT&CK: T1557.002).
 *
 * Règle appliquée ici : on maintient une table d'observation IP -> MAC
 * (via TrafficAnalyzer.updateArpTableAndCheckChange). Si une IP déjà connue
 * se voit soudainement associée à une NOUVELLE adresse MAC, c'est un signal
 * fort de spoofing (dans un réseau normal, l'association IP<->MAC d'une
 * machine change rarement, sauf renouvellement DHCP légitime ou changement
 * de carte réseau).
 *
 * Limite connue (à documenter dans le README) : ce détecteur peut produire
 * un faux positif lors d'un changement légitime (ex: la machine a été
 * redémarrée avec une nouvelle carte réseau virtuelle). C'est un compromis
 * assumé pour rester simple en v1.
 */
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
