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
git clone <url-de-ton-repo>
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

## Résultats

*(À compléter avec tes propres captures d'écran et mesures une fois les
tests réalisés dans ton lab — voir la grille de résultats dans
docs/TESTING.md. C'est cette section, remplie avec de vraies données, qui
rendra le projet le plus convaincant pour un recruteur.)*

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
