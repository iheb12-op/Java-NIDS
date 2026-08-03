# Architecture de J-NIDS

```
Network Interface
        │
        ▼
Packet Capture Layer     → PacketCaptureService (Pcap4J, thread dédié)
        │
        ▼
Packet Parser              → PacketParser (Ethernet/IP/TCP/UDP/ARP/ICMP → PacketEvent)
        │
        ▼
Traffic Analyzer            → TrafficAnalyzer (fenêtre glissante, table ARP)
        │
        ▼
Detection Engine             → DetectionEngine + Detector[] (Strategy pattern)
        │            ├── PortScanDetector
        │            ├── SynFloodDetector
        │            └── ArpSpoofDetector
        ▼
Alert Manager                 → AlertManager (console, fichier, buffer mémoire)
        │
        ▼
Database                       → DatabaseManager (SQLite, JDBC)
        │
        ▼
Dashboard                       → Spring Boot REST API + HTML/CSS/JS statique
```

## Patterns de conception utilisés

| Pattern | Où | Pourquoi |
|---|---|---|
| Observer | `PacketEventListener` | Découple capture et traitement : la capture ne connaît pas la détection |
| Strategy | `Detector` (interface) | Ajouter une règle de détection = créer une classe, sans toucher au moteur |
| Repository (simplifié) | `DatabaseManager` | Isole toute la logique SQL du reste de l'application |
| Immutable value objects | `PacketEvent`, `Alert` (records Java) | Sécurité thread, pas d'effets de bord entre couches |

## Flux d'exécution d'un paquet

1. `PcapHandle.loop()` reçoit un paquet brut depuis libpcap.
2. `PacketParser.parse()` le transforme en `PacketEvent` immuable.
3. `DetectionEngine.onPacket()` est notifié (Observer).
4. `TrafficAnalyzer.record()` alimente l'historique glissant.
5. Chaque `Detector.evaluate()` est appelé avec l'événement + l'analyzer.
6. Toute `Alert` produite est envoyée à `AlertManager.raise()`.
7. `AlertManager` : affiche en console, écrit dans `logs/alerts.log`,
   persiste en SQLite via `DatabaseManager`, garde en mémoire pour le dashboard.
8. Le frontend interroge `/api/alerts` et `/api/statistics` toutes les 3s.

## Concurrence

- La capture tourne dans un **thread dédié** (`jnids-capture-thread`), séparé
  du pool de threads HTTP de Tomcat, pour ne jamais bloquer l'API REST.
- `TrafficAnalyzer` utilise des structures concurrentes (`ConcurrentHashMap`,
  `ConcurrentLinkedDeque`) car elle est lue/écrite par le thread de capture
  ET potentiellement par des futurs endpoints d'inspection.
- `AlertManager` synchronise l'accès à son buffer mémoire (`synchronized`)
  car il peut être appelé très fréquemment en cas d'attaque (beaucoup
  d'alertes en peu de temps).

## Limites connues (assumées en v1)

- Un seul thread de capture actif à la fois (pas de multi-interface simultané).
- Détection **signature-based** simple (seuils), pas de scoring statistique/ML.
- Pas d'authentification sur l'API REST/dashboard (à ajouter avant tout usage
  en dehors d'un lab isolé).
- IPv6 non géré en v1 (seul IPv4 + ARP sont parsés).
