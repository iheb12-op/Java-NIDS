package com.jnids.capture;

import com.jnids.parser.PacketEvent;
import com.jnids.parser.PacketParser;
import org.pcap4j.core.*;
import org.pcap4j.packet.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Cœur de la couche "Packet Capture Layer" de l'architecture.
 *
 * Responsabilité UNIQUE : ouvrir une interface réseau en mode promiscuous,
 * lire les paquets qui transitent, les transmettre au PacketParser, puis
 * notifier tous les listeners enregistrés (analyzer, detection engine...).
 *
 * Ce service ne prend AUCUNE décision de sécurité : ce n'est pas son rôle
 * (séparation des responsabilités).
 *
 * Fonctionnement de Pcap4J en interne :
 *  - PcapNetworkInterface.openLive(...) ouvre un "handle" sur la carte réseau.
 *  - Le mode "promiscuous" désactive le filtrage matériel de la carte réseau :
 *    normalement, une carte ne remonte au système que les trames qui lui sont
 *    adressées (à sa MAC) ou en broadcast/multicast. En mode promiscuous,
 *    TOUTES les trames visibles sur le segment réseau sont remontées — c'est
 *    indispensable pour un IDS qui doit voir le trafic des autres machines
 *    (ex: sur un port mirror / SPAN, ou un hub, ou en tant que passerelle).
 *  - handle.loop(count, listener) bloque le thread appelant et invoke le
 *    listener pour chaque paquet reçu. On l'exécute donc dans un thread
 *    séparé pour ne jamais bloquer l'application (ni l'API REST).
 */
@Service
public class PacketCaptureService {

    private static final Logger log = LoggerFactory.getLogger(PacketCaptureService.class);

    private final NetworkInterfaceLister interfaceLister;
    private final PacketParser packetParser = new PacketParser();
    private final List<PacketEventListener> listeners = new CopyOnWriteArrayList<>();

    @Value("${jnids.capture.snapshot-length:65536}")
    private int snapshotLength;

    @Value("${jnids.capture.read-timeout-millis:10}")
    private int readTimeoutMillis;

    @Value("${jnids.capture.promiscuous:true}")
    private boolean promiscuous;

    private PcapHandle handle;
    private Thread captureThread;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong packetCount = new AtomicLong(0);
    private String currentInterface;

    public PacketCaptureService(NetworkInterfaceLister interfaceLister) {
        this.interfaceLister = interfaceLister;
    }

    public void addListener(PacketEventListener listener) {
        listeners.add(listener);
    }

    public synchronized void start(String interfaceName) throws PcapNativeException {
        if (running.get()) {
            throw new IllegalStateException("La capture est déjà en cours sur " + currentInterface);
        }

        PcapNetworkInterface device = interfaceLister.findByName(interfaceName);

        PcapNetworkInterface.PromiscuousMode mode = promiscuous
                ? PcapNetworkInterface.PromiscuousMode.PROMISCUOUS
                : PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS;

        this.handle = device.openLive(snapshotLength, mode, readTimeoutMillis);
        this.currentInterface = interfaceName;
        this.running.set(true);
        this.packetCount.set(0);

        PacketListener pcap4jListener = rawPacket -> {
            try {
                int wireLength = rawPacket.length();
                PacketEvent event = packetParser.parse(rawPacket, wireLength);
                packetCount.incrementAndGet();
                if (event != null) {
                    for (PacketEventListener listener : listeners) {
                        try {
                            listener.onPacket(event);
                        } catch (Exception ex) {
                            // Un listener qui échoue ne doit jamais interrompre la capture.
                            log.error("Erreur dans un listener de paquet", ex);
                        }
                    }
                }
            } catch (Exception e) {
                log.warn("Impossible de parser un paquet: {}", e.getMessage());
            }
        };

        captureThread = new Thread(() -> {
            try {
                log.info("Capture démarrée sur l'interface {}", interfaceName);
                // -1 = capture illimitée jusqu'à handle.breakLoop() / stop()
                handle.loop(-1, pcap4jListener);
            } catch (Exception e) {
                if (running.get()) {
                    log.error("Erreur pendant la capture réseau", e);
                }
            } finally {
                running.set(false);
                log.info("Capture arrêtée sur l'interface {}", interfaceName);
            }
        }, "jnids-capture-thread");

        captureThread.setDaemon(true);
        captureThread.start();
    }

    public synchronized void stop() {
        if (!running.get() || handle == null) {
            return;
        }
        try {
            running.set(false);
            handle.breakLoop();
            handle.close();
        } catch (Exception e) {
            log.warn("Erreur lors de l'arrêt de la capture: {}", e.getMessage());
        }
    }

    public boolean isRunning() {
        return running.get();
    }

    public long getPacketCount() {
        return packetCount.get();
    }

    public String getCurrentInterface() {
        return currentInterface;
    }
}
