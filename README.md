# J-NIDS — Java Network Intrusion Detection System

<div align="center">

**A lightweight, real-time Network IDS built with Java 17**

[![Java](https://img.shields.io/badge/Java-17-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white)](https://openjdk.org/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3-6DB33F?style=for-the-badge&logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Maven](https://img.shields.io/badge/Build-Maven-C71A36?style=for-the-badge&logo=apachemaven&logoColor=white)](https://maven.apache.org/)
[![SQLite](https://img.shields.io/badge/Storage-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)

[Features](#-features) · [Architecture](#-architecture) · [Quick Start](#-quick-start) · [API](#-api-overview) · [Validation](#-lab-validation) · [Limitations](#-limitations)

</div>

---

## Overview

**J-NIDS** is an educational, defensive network-monitoring application written in Java. It captures packets from a selected network interface, analyzes traffic with configurable detection thresholds, records alerts, and presents monitoring information through a web dashboard.

The project explores packet capture, protocol analysis, detection logic, backend design, persistence, and SOC-oriented visualization in one practical lab.

> **Scope:** this is a learning and lab project, not a production-grade IDS or a replacement for a mature network-security platform.

## ✨ Features

| Area | Capabilities |
|---|---|
| Packet capture | Live capture from a selected interface using Pcap4J |
| Detection | Port-scan patterns, SYN-flood-like traffic patterns, and suspicious IP-to-MAC changes |
| Alert handling | Severity levels, console output, logging, and SQLite persistence |
| Web dashboard | Dashboard, alerts, live traffic, statistics, settings, and about pages |
| Analysis | Protocol distribution, active IPs, destination ports, and traffic-rate metrics |
| API | REST endpoints for capture control, alerts, interfaces, statistics, and thresholds |
| Testing | JUnit tests for the detection engine |

## 🧱 Architecture

```text
Network Interface
       |
       v
Pcap4J Packet Capture
       |
       v
Packet Parser
       |
       v
Traffic Analyzer (sliding time window)
       |
       v
Detection Engine
       |
       v
Alert Manager ------> SQLite
       |
       v
Spring Boot REST API
       |
       v
Web Dashboard
```

### Main components

- **Capture layer:** obtains packets from the selected interface.
- **Analysis layer:** extracts packet and flow-related information over time windows.
- **Detection layer:** evaluates traffic against configured detection thresholds.
- **Alert layer:** assigns severity and forwards events to logs and persistent storage.
- **Presentation layer:** exposes REST endpoints and a multi-page dashboard.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design details.

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Language | Java 17 |
| Build | Maven |
| Packet capture | Pcap4J / libpcap |
| Backend and REST API | Spring Boot 3 |
| Persistence | SQLite / JDBC |
| Frontend | HTML, CSS, JavaScript |
| Dashboard charts | Chart.js |
| Containers | Docker Compose |
| Tests | JUnit 5 |

## 🚀 Quick Start

### Requirements

- Linux is recommended for packet-capture labs (Ubuntu or Kali Linux).
- JDK 17.
- Maven.
- libpcap development libraries.
- Permission to capture traffic on the chosen interface.

Install the system packages on Ubuntu:

```bash
sudo apt update
sudo apt install openjdk-17-jdk maven libpcap-dev git -y
```

### 1. Clone the repository

```bash
git clone https://github.com/iheb12-op/Java-NIDS.git
cd Java-NIDS
```

### 2. Build and test

```bash
mvn clean package
mvn test
```

### 3. Start the application

```bash
java -jar target/java-nids.jar
```

Open **http://localhost:8080** in your browser.

> If the packaged JAR name differs in your local build, check the generated files in `target/` and use the actual JAR filename.

### Packet-capture permissions

Packet capture may require elevated privileges or Linux capabilities. For a controlled lab, follow your operating system's libpcap/Pcap4J permission guidance. Avoid running a web application as root on a production or shared machine.

## 🖥️ Using the Dashboard

1. Open the dashboard at `http://localhost:8080`.
2. Select the network interface to monitor.
3. Start capture.
4. Review packet activity, statistics, and generated alerts.
5. Adjust supported detection thresholds from Settings when needed.

The Live Traffic page uses periodic polling; it is not a packet-by-packet WebSocket stream.

## 🔌 API Overview

The application exposes REST endpoints, including:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/capture/interfaces` | List available capture interfaces |
| POST | `/api/capture/start` | Start capture on an interface |
| GET | `/api/alerts` | Retrieve alerts |
| GET | `/api/statistics` | Retrieve traffic statistics |
| GET / POST | `/api/settings/thresholds` | Read or update supported detection thresholds |

Example:

```bash
curl http://localhost:8080/api/capture/interfaces
curl http://localhost:8080/api/alerts
curl http://localhost:8080/api/statistics
```

For capture start, send JSON with the interface name:

```bash
curl -X POST http://localhost:8080/api/capture/start \
  -H "Content-Type: application/json" \
  -d '{"interfaceName":"eth0"}'
```

## 📸 Screenshots

### Dashboard

![J-NIDS dashboard](docs/screenshots/dashboard-overview.png)

### Alerts

![J-NIDS alerts](docs/screenshots/alerts-page.png)

### Live traffic

![J-NIDS live traffic](docs/screenshots/live-traffic-page.png)

## 🧪 Lab Validation

The README's documented lab run used a Kali Linux VM and a Windows 11 host connected through a VMware Host-only network.

| Scenario | Observed result in the documented lab |
|---|---|
| TCP SYN port scan | Port-scan alert generated |
| High volume of unanswered SYN packets during the scan | SYN-flood-pattern alert generated |
| Unexpected IP-to-MAC mapping change | ARP-spoofing alert generated |

The recorded tests reported detection of all three scenarios. The scan also triggered the SYN-pattern detector because many SYN packets did not receive matching ACK responses; this is a lab observation, not proof that every SYN burst is a denial-of-service attack.

See [docs/TESTING.md](docs/TESTING.md) for the test procedure.

## ⚠️ Limitations

- Detection is threshold/signature-oriented; it is not machine-learning-based.
- Threshold tuning is required to reduce false positives in different traffic environments.
- The dashboard/API has no authentication in the documented version.
- Capture is limited to one interface at a time.
- IPv6 is not supported in the current documented version.
- Live Traffic uses polling rather than WebSockets.

**Security recommendation:** run this project only in an isolated, authorized lab. Do not expose its unauthenticated dashboard/API to an untrusted network.

## 🧭 Possible Next Steps

- Add authentication and role-based access.
- Improve detection-rule configuration and alert context.
- Add IPv6 support.
- Add WebSocket-based live updates.
- Evaluate detection quality with repeatable datasets and documented metrics.

## 📄 License and Responsible Use

This repository describes an educational project. Use packet capture and traffic-generation tools only on systems and networks you own or are explicitly authorized to test.
