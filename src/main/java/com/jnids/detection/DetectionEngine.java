package com.jnids.detection;

import com.jnids.alert.Alert;
import com.jnids.alert.AlertManager;
import com.jnids.analyzer.TrafficAnalyzer;
import com.jnids.capture.PacketCaptureService;
import com.jnids.capture.PacketEventListener;
import com.jnids.parser.PacketEvent;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;

/**
 * DetectionEngine est le chef d'orchestre de la couche détection.
 *
 * Il s'enregistre comme PacketEventListener auprès du PacketCaptureService
 * (pattern Observer) : à chaque paquet décodé, il :
 *   1. Alimente le TrafficAnalyzer (mémoire glissante).
 *   2. Fait évaluer l'événement par CHAQUE Detector enregistré (pattern
 *      Strategy — cf Detector.java).
 *   3. Transmet toute alerte générée à l'AlertManager.
 *
 * Spring injecte automatiquement TOUTES les implémentations de l'interface
 * Detector présentes dans le contexte (List<Detector>) — c'est ce qui rend
 * l'ajout d'une nouvelle règle de détection totalement transparent : il
 * suffit de créer une nouvelle classe @Component implémentant Detector,
 * sans toucher à ce fichier (principe Open/Closed).
 */
@Component
public class DetectionEngine implements PacketEventListener {

    private final TrafficAnalyzer trafficAnalyzer;
    private final List<Detector> detectors;
    private final AlertManager alertManager;
    private final PacketCaptureService captureService;

    public DetectionEngine(TrafficAnalyzer trafficAnalyzer,
                            List<Detector> detectors,
                            AlertManager alertManager,
                            PacketCaptureService captureService) {
        this.trafficAnalyzer = trafficAnalyzer;
        this.detectors = detectors;
        this.alertManager = alertManager;
        this.captureService = captureService;
    }

    @PostConstruct
    public void register() {
        captureService.addListener(this);
    }

    @Override
    public void onPacket(PacketEvent event) {
        trafficAnalyzer.record(event);

        for (Detector detector : detectors) {
            Optional<Alert> alert = detector.evaluate(event, trafficAnalyzer);
            alert.ifPresent(alertManager::raise);
        }
    }
}
