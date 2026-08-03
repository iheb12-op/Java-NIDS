package com.jnids.alert;

import java.time.Instant;

public record Alert(
        Long id,                 // null tant que non persistée en base (auto-généré par SQLite)
        String attackType,       // ex: "PORT_SCAN", "SYN_FLOOD", "ARP_SPOOFING"
        String sourceIp,
        String destinationIp,    // peut être null (ex: ARP spoofing = pas de destination unique)
        Severity severity,
        Instant timestamp,
        String details           // description libre lisible par un humain
) {
    /** Constructeur pratique pour créer une nouvelle alerte (avant persistance, donc id=null). */
    public static Alert of(String attackType, String sourceIp, String destinationIp,
                            Severity severity, String details) {
        return new Alert(null, attackType, sourceIp, destinationIp, severity, Instant.now(), details);
    }
}
