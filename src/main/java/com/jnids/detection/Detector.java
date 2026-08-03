package com.jnids.detection;

import com.jnids.alert.Alert;
import com.jnids.analyzer.TrafficAnalyzer;
import com.jnids.parser.PacketEvent;

import java.util.Optional;

/**
 * Contrat commun à toutes les règles de détection (pattern Strategy).
 * Chaque implémentation encapsule UNE logique d'attaque (port scan, syn
 * flood, arp spoofing...), ce qui permet d'en ajouter de nouvelles sans
 * jamais modifier le DetectionEngine (principe Open/Closed).
 *
 * evaluate() est appelé à chaque nouveau paquet ; le TrafficAnalyzer est
 * passé en paramètre car c'est lui qui détient l'état agrégé (fenêtre
 * glissante) nécessaire pour repérer un pattern, pas le paquet isolé.
 */
public interface Detector {

    /**
     * Analyse l'événement courant à la lumière de l'historique de trafic,
     * et retourne une alerte si un pattern d'attaque est identifié.
     */
    Optional<Alert> evaluate(PacketEvent event, TrafficAnalyzer analyzer);

    /** Nom technique de la règle, utilisé dans les logs et la configuration. */
    String name();
}
