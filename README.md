# J-NIDS — Java Lightweight Network Intrusion Detection System

Un IDS réseau léger écrit en Java, capable de capturer le trafic en temps
réel, de détecter des comportements suspects (scan de ports, SYN flood, ARP
spoofing) et de les visualiser dans un dashboard façon SOC.

Projet pédagogique construit pour comprendre en profondeur : capture réseau
bas niveau, modèle OSI, détection d'intrusion signature-based, et
architecture logicielle Java professionnelle.

---

## Sommaire

- [Description](#description)
- [Architecture](#architecture)
- [Technologies](#technologies)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Tests de sécurité](#tests-de-sécurité)
- [Résultats](#résultats)
- [Limitations](#limitations)
- [Améliorations futures](#améliorations-futures)

---

## Description

J-NIDS analyse le trafic réseau en direct sur une interface donnée et
applique des règles de détection de type Blue Team :

- **Port Scan** : détecte une IP source contactant un grand nombre de ports
  distincts en peu de temps (ex: `nmap -sS`).
- **SYN Flood** : détecte un volume anormal de paquets TCP SYN sans ACK
  correspondant (déni de service).
- **ARP Spoofing** : détecte un changement suspect d'association IP↔MAC
  (empoisonnement de cache ARP, attaque Man-in-the-Middle).

Chaque alerte est classée par sévérité (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`),
affichée en console, journalisée, persistée en base SQLite, et visible en
temps quasi-réel dans un dashboard web.

## Architecture

```
Network Interface → Packet Capture (Pcap4J) → Packet Parser
   → Traffic Analyzer (fenêtre glissante) → Detection Engine
   → Alert Manager → Database (SQLite) → Dashboard (Spring Boot + JS)
```

Détails complets, patterns de conception et choix techniques :
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Technologies

| Catégorie | Choix |
|---|---|
| Langage | Java 17 |
| Build | Maven |
| Capture réseau | Pcap4J (wrapper libpcap) |
| API REST | Spring Boot 3 |
| Base de données | SQLite (JDBC, org.xerial) |
| Frontend | HTML / CSS / JavaScript vanilla |
| Déploiement | Docker / Docker Compose |
| Tests | JUnit 5 |

## Installation

### Prérequis système (Linux — Ubuntu/Kali recommandé)

```bash
sudo apt update
sudo apt install openjdk-17-jdk maven libpcap-dev git -y
```

### Cloner et builder

```bash
git clone https://github.com/iheb12-op/Java-NIDS.git
cd Java-NIDS
mvn clean package
```

### Donner les droits de capture réseau (sans lancer en root)

```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which java))
```

> Alternative rapide pour un lab : `sudo java -jar target/java-nids.jar`
> (déconseillé hors environnement de test — voir [Limitations](#limitations)).

### Lancer l'application

```bash
java -jar target/java-nids.jar
```

Le dashboard est accessible sur **http://localhost:8080**.

### Avec Docker

```bash
docker compose up --build
```

## Utilisation

1. Ouvrir le dashboard (`http://localhost:8080`).
2. Choisir une interface réseau dans le menu déroulant.
3. Cliquer sur **▶ Démarrer**.
4. Observer les paquets, alertes et statistiques en temps réel.

L'API REST est aussi directement utilisable :

```bash
curl http://localhost:8080/api/capture/interfaces
curl -X POST http://localhost:8080/api/capture/start \
     -H "Content-Type: application/json" \
     -d '{"interfaceName":"eth0"}'
curl http://localhost:8080/api/alerts
curl http://localhost:8080/api/statistics
```

## Tests de sécurité

Guide complet (nmap, hping3, arpspoof, comparaison avec Wireshark) :
[docs/TESTING.md](docs/TESTING.md).

Tests unitaires du moteur de détection :

```bash
mvn test
```

## Screenshots

### Dashboard — vue d'ensemble avec 7 alertes réelles détectées (Port Scan, SYN Flood, ARP Spoofing)
![Dashboard J-NIDS](docs/screenshots/dashboard-overview.png)

### Page Alerts — table complète, filtrable et exportable
![Page Alerts](docs/screenshots/alerts-page.png)

### Page Live Traffic — flux d'événements et Top Talkers en temps réel
![Page Live Traffic](docs/screenshots/live-traffic-page.png)

## Frontend — Dashboard SOC

Le dashboard a été entièrement reconstruit en interface multi-pages
professionnelle (HTML5 / CSS3 / JavaScript ES6 / Bootstrap 5 / Chart.js /
Font Awesome, dark mode uniquement), inspirée de l'ergonomie d'outils type
Splunk / Wazuh / Kibana sans en copier le design.

```
src/main/resources/static/
├── index.html                 → redirige vers pages/dashboard.html
├── components/                → fragments HTML réutilisables (sidebar, navbar, alert-card)
├── css/
│   ├── style.css               → design tokens, reset, layout
│   ├── components.css          → sidebar, navbar, cartes, table, badges, panneau latéral
│   ├── dashboard.css           → styles propres à des pages spécifiques
│   └── animations.css          → fade/slide/pulse/skeleton, avec respect de prefers-reduced-motion
├── js/
│   ├── utils.js                 → formatage, debounce, toasts, export CSV/JSON, anti-XSS
│   ├── api.js                    → point d'accès UNIQUE à l'API REST (URL configurable)
│   ├── layout.js                 → injection sidebar/navbar, horloge, statut capture, pouls réseau
│   ├── charts.js                  → fabriques Chart.js réutilisables (thème sombre cohérent)
│   ├── dashboard.js, alerts.js, statistics.js, live-traffic.js, settings.js
│                                    → logique propre à chaque page
└── pages/
    ├── dashboard.html · alerts.html · statistics.html
    ├── live-traffic.html · settings.html · about.html
```

**Pages** : Dashboard (8 cartes statistiques animées + 3 graphiques + alertes
récentes), Alerts (table avec recherche/tri/filtres/pagination/export
CSV+JSON/panneau de détail latéral), Live Traffic (flux d'événements + Top
Talkers + répartition protocolaire), Statistics (top IP/ports/protocoles,
évolution des attaques, heatmap horaire réelle, temps moyen entre alertes),
Settings (seuils de détection modifiables à chaud côté backend, préférences
d'affichage côté navigateur), About.

**Principe de transparence des données** : toute valeur affichée provient
du backend et reflète du trafic réellement capturé — rien n'est simulé côté
frontend. La page Live Traffic fonctionne par polling (pas de flux
paquet-par-paquet en v1, ce qui nécessiterait un WebSocket — voir
Améliorations futures) ; ceci est documenté explicitement dans l'interface
elle-même plutôt que dissimulé.

**Endpoints backend ajoutés pour ce frontend** :
- `GET/POST /api/settings/thresholds` — lecture/écriture à chaud des seuils
  de détection (Port Scan, SYN Flood), en mémoire uniquement.
- `/api/statistics` enrichi avec `packetsByProtocol`, `packetsPerSecond`,
  `topActiveIps`, `topDestinationPorts` (calculés par le nouveau composant
  `PacketStatsCollector`).

## Résultats

Tests réalisés en conditions réelles : Kali Linux (VM VMware, réseau
Host-only VMnet1, IP `192.168.230.131`) attaquant une machine Windows 11
hôte (IP `192.168.230.1`), avec J-NIDS capturant en temps réel sur
l'interface VMnet1.

| Test | Outil | Détecté ? | Sévérité | Délai de détection | Source → Destination |
|---|---|---|---|---|---|
| Port Scan | `nmap -sS -Pn -p 1-500` | ✅ Oui | HIGH | < 10s (seuil configuré) | 192.168.230.131 → 192.168.230.1 |
| SYN Flood | Effet de bord du scan nmap (500 SYN sans réponse) | ✅ Oui | CRITICAL | < 10s | 192.168.230.131 → 192.168.230.1 |
| ARP Spoofing | `arpspoof -i eth0 -t 192.168.230.1 192.168.230.2` | ✅ Oui | CRITICAL | Quasi-instantané | 192.168.230.2 (MAC changée de `00:0c:29:f4:82:ea` vers `00:00:00:00:00:00`) |

**Observations et enseignements :**

- Un scan `nmap -sS` sur une plage de ports filtrés par le pare-feu de la
  cible génère à la fois le pattern "Port Scan" (nombreux ports distincts
  contactés) ET le pattern "SYN Flood" (nombreux SYN sans ACK reçu, car
  aucun port ne répond) : les deux détecteurs se sont déclenchés
  légitimement sur le même trafic, ce qui illustre bien qu'ils capturent
  deux angles complémentaires d'un même événement réseau.

- **Faux positif identifié et corrigé** : la première version du
  `PortScanDetector` comptait tous les paquets TCP/UDP pour calculer les
  "ports distincts contactés", sans distinguer une tentative de connexion
  (SYN) d'une réponse de serveur. Résultat : la navigation web normale
  (un navigateur ouvrant plusieurs connexions parallèles vers un même
  CDN, chacune sur un port éphémère différent) déclenchait de fausses
  alertes PORT_SCAN. Correction appliquée : ne compter que les paquets TCP
  avec flag SYN=true et ACK=false (véritables tentatives de connexion),
  ce qui élimine ce faux positif tout en conservant la détection réelle.

- L'IP `192.168.230.2` utilisée dans le test ARP Spoofing n'existe pas
  réellement sur le réseau — c'est une IP arbitraire choisie pour le test.
  `arpspoof` a donc annoncé une fausse association pour une IP fictive ;
  le détecteur a correctement identifié le changement d'association
  IP→MAC malgré cela, ce qui valide la logique de détection.

- **Performance** : capture stable sur plusieurs milliers de paquets
  (testé jusqu'à ~21 000 paquets capturés en continu) sans dégradation
  visible de la réactivité du dashboard (rafraîchissement toutes les 3s).

**Point d'attention pour la reproduction de ces tests** : sous VMware, le
mode réseau **Bridged** fonctionne mal avec certaines cartes Wi-Fi (échec
de négociation DHCP côté VM). Le mode **Host-only** (VMnet dédié) s'est
révélé plus fiable pour ce type de test en laboratoire local.

## Limitations

- Détection **signature-based** simple (seuils configurables), pas de
  scoring statistique ni de machine learning en v1.
- Pas d'authentification sur l'API REST/dashboard : à réserver à un usage
  en lab isolé, ou à sécuriser (Spring Security) avant tout autre usage.
- Capture mono-interface à la fois.
- IPv6 non supporté en v1 (IPv4 + ARP uniquement).
- Faux positifs possibles sur réseaux à fort trafic légitime (seuils à
  ajuster dans `application.yml` selon l'environnement réel).

## Améliorations futures

- Règles configurables en YAML externe (chargées à chaud).
- Detection engine à base de signatures façon Snort (règles textuelles).
- Modèle de scoring statistique / ML léger pour réduire les faux positifs.
- Export JSON/CSV des alertes, notifications email/Slack.
- Support multi-interface simultané.
- Authentification sur le dashboard (Spring Security + JWT).
- WebSocket pour un dashboard temps réel sans polling.

---

## Licence

Projet pédagogique — libre d'utilisation à des fins d'apprentissage.
À utiliser uniquement sur des réseaux dont tu as l'autorisation explicite.
