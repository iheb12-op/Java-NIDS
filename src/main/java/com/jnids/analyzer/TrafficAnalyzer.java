package com.jnids.analyzer;

import com.jnids.parser.PacketEvent;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.ReentrantLock;

/**
 * TrafficAnalyzer est la mémoire à court terme du système.
 *
 * Pourquoi cette couche est indispensable : un paquet unique ne dit presque
 * rien sur une intention malveillante. Un scan de ports, une attaque SYN
 * flood ou un empoisonnement ARP ne sont détectables qu'en observant une
 * SÉRIE d'événements sur une fenêtre de temps (ex: "50 ports différents en
 * 10 secondes depuis la même IP"). Le TrafficAnalyzer construit et maintient
 * cet historique glissant, que les Detectors interrogeront ensuite.
 *
 * Concept clé : "fenêtre glissante" (sliding window). On garde uniquement les
 * événements des N dernières secondes ; les plus anciens sont purgés au fur
 * et à mesure, pour que la mémoire du processus reste bornée (indispensable
 * pour un outil censé tourner en continu sur un vrai réseau).
 */
@Component
public class TrafficAnalyzer {

    @Value("${jnids.analyzer.window-seconds:15}")
    private int windowSeconds;

    /** Historique des paquets TCP/UDP par IP source, pour calculer distinct ports / compteurs SYN. */
    private final Map<String, Deque<PacketEvent>> eventsBySourceIp = new ConcurrentHashMap<>();

    /** Table ARP observée : IP -> dernière MAC connue (pour détecter les changements suspects). */
    private final Map<String, String> arpTable = new ConcurrentHashMap<>();

    private final ReentrantLock pruneLock = new ReentrantLock();

    /** Enregistre un nouvel événement dans l'historique de son IP source. */
    public void record(PacketEvent event) {
        if (event.sourceIp() == null) {
            return;
        }
        eventsBySourceIp
                .computeIfAbsent(event.sourceIp(), k -> new java.util.concurrent.ConcurrentLinkedDeque<>())
                .addLast(event);
        pruneOld(event.sourceIp());
    }

    /** Supprime les événements plus vieux que la fenêtre glissante configurée. */
    private void pruneOld(String sourceIp) {
        Deque<PacketEvent> deque = eventsBySourceIp.get(sourceIp);
        if (deque == null) return;
        Instant cutoff = Instant.now().minusSeconds(windowSeconds);
        while (!deque.isEmpty() && deque.peekFirst().timestamp().isBefore(cutoff)) {
            deque.pollFirst();
        }
    }

    /**
     * Nombre de ports de destination DISTINCTS contactés par une IP source
     * sur les N dernières secondes.
     *
     * Pour le TCP, on ne compte que les vraies tentatives de connexion
     * (flag SYN=true, ACK=false). Sans ce filtre, du trafic de retour
     * légitime (un serveur/CDN répondant sur plusieurs connexions
     * parallèles à un navigateur) est compté comme "ports distincts
     * contactés" et déclenche un faux positif — c'est un cas réel
     * rencontré et corrigé pendant les tests de ce projet (voir README,
     * section Résultats).
     */
    public int distinctDestPorts(String sourceIp, int lastSeconds) {
        return (int) recentEvents(sourceIp, lastSeconds).stream()
                .filter(e -> e.destPort() != null)
                .filter(e -> !"TCP".equals(e.protocol()) || (e.synFlag() && !e.ackFlag()))
                .map(PacketEvent::destPort)
                .distinct()
                .count();
    }

    /** Nombre de paquets TCP avec flag SYN=true et ACK=false (tentative de connexion) sur la fenêtre. */
    public long countSynWithoutAck(String sourceIp, int lastSeconds) {
        return recentEvents(sourceIp, lastSeconds).stream()
                .filter(e -> "TCP".equals(e.protocol()) && e.synFlag() && !e.ackFlag())
                .count();
    }

    /** Nombre de paquets TCP avec SYN=true et ACK=true (connexion complétée normalement) sur la fenêtre. */
    public long countSynAck(String sourceIp, int lastSeconds) {
        return recentEvents(sourceIp, lastSeconds).stream()
                .filter(e -> "TCP".equals(e.protocol()) && e.synFlag() && e.ackFlag())
                .count();
    }

    private List<PacketEvent> recentEvents(String sourceIp, int lastSeconds) {
        Deque<PacketEvent> deque = eventsBySourceIp.get(sourceIp);
        if (deque == null) return Collections.emptyList();
        Instant cutoff = Instant.now().minusSeconds(lastSeconds);
        List<PacketEvent> result = new ArrayList<>();
        for (PacketEvent e : deque) {
            if (!e.timestamp().isBefore(cutoff)) {
                result.add(e);
            }
        }
        return result;
    }

    /**
     * Met à jour la table ARP observée et retourne l'ancienne MAC si elle
     * existait et diffère de la nouvelle (signe potentiel d'ARP spoofing).
     * Retourne null si c'est la première fois qu'on voit cette IP, ou si la
     * MAC n'a pas changé.
     */
    public String updateArpTableAndCheckChange(String ip, String newMac) {
        String previousMac = arpTable.get(ip);
        arpTable.put(ip, newMac);
        if (previousMac != null && !previousMac.equalsIgnoreCase(newMac)) {
            return previousMac;
        }
        return null;
    }

    public Map<String, String> getArpTableSnapshot() {
        return new HashMap<>(arpTable);
    }

    /** Liste des IP sources actuellement "actives" dans la fenêtre (utile pour le dashboard). */
    public Set<String> getActiveSourceIps() {
        return new HashSet<>(eventsBySourceIp.keySet());
    }
}
