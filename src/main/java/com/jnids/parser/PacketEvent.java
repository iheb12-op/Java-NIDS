package com.jnids.parser;

import java.time.Instant;

/**
 * PacketEvent est la représentation "métier" d'un paquet réseau, une fois
 * décodé. C'est la frontière entre le monde "réseau bas niveau" (Pcap4J,
 * octets, en-têtes Ethernet/IP/TCP) et le monde "détection" (analyzers,
 * detectors) qui ne doit plus jamais manipuler de paquet brut.
 *
 * On utilise un "record" Java (Java 16+) : classe immuable, avec
 * constructeur, getters, equals/hashCode/toString générés automatiquement.
 * L'immutabilité est importante ici car ces objets vont être lus par
 * plusieurs threads (capture, analyse, dashboard) sans synchronisation
 * complexe.
 */
public record PacketEvent(
        Instant timestamp,
        String sourceMac,
        String destMac,
        String sourceIp,
        String destIp,
        String protocol,       // "TCP", "UDP", "ARP", "ICMP", "OTHER"
        Integer sourcePort,    // null si non applicable (ARP, ICMP...)
        Integer destPort,      // null si non applicable
        boolean synFlag,
        boolean ackFlag,
        int length,            // taille totale du paquet en octets
        String arpSenderIp,    // renseigné uniquement pour les paquets ARP
        String arpSenderMac    // renseigné uniquement pour les paquets ARP
) {

    /** Affichage lisible façon "log SOC", utilisé par la console et les logs. */
    public String toDisplayString() {
        StringBuilder sb = new StringBuilder();
        sb.append("[PACKET]\n");
        sb.append(" SRC IP: ").append(sourceIp != null ? sourceIp : "-").append("\n");
        sb.append(" DST IP: ").append(destIp != null ? destIp : "-").append("\n");
        sb.append(" Protocol: ").append(protocol).append("\n");
        if (sourcePort != null) sb.append(" SRC PORT: ").append(sourcePort).append("\n");
        if (destPort != null) sb.append(" DST PORT: ").append(destPort).append("\n");
        return sb.toString();
    }
}
