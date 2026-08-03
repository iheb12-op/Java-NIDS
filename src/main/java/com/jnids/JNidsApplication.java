package com.jnids;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Point d'entrée de J-NIDS.
 *
 * Démarre :
 *  - Le contexte Spring (injection de dépendances de tous les @Component :
 *    capture, analyzer, detectors, alert manager, database manager).
 *  - Le serveur web embarqué (Tomcat) exposant l'API REST + le dashboard
 *    statique, sur le port configuré dans application.yml (8080 par défaut).
 *
 * La capture réseau elle-même NE démarre PAS automatiquement au boot :
 * elle nécessite un choix explicite d'interface (droits root/capability
 * obligatoires), déclenché via le dashboard ou POST /api/capture/start.
 * C'est un choix de sécurité : ne jamais capturer du trafic sans action
 * humaine explicite.
 */
@SpringBootApplication
public class JNidsApplication {
    public static void main(String[] args) {
        SpringApplication.run(JNidsApplication.class, args);
    }
}
