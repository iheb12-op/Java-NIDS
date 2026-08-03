package com.jnids.capture;

import com.jnids.parser.PacketEvent;

/**
 * Contrat implémenté par tout composant souhaitant être notifié à chaque
 * nouveau paquet décodé (pattern Observer). C'est ce qui découple la couche
 * de capture (qui ne connaît rien de la détection) de la couche d'analyse.
 */
@FunctionalInterface
public interface PacketEventListener {
    void onPacket(PacketEvent event);
}
