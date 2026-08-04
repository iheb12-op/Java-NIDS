package com.jnids.web;

import com.jnids.detection.PortScanDetector;
import com.jnids.detection.SynFloodDetector;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Expose les seuils de détection actuellement actifs et permet de les
 * modifier SANS redémarrer l'application. Utile en usage réel (SOC) : un
 * analyste doit pouvoir durcir ou assouplir la sensibilité selon le
 * contexte (ex: pendant une campagne de pentest planifiée) sans recompiler.
 *
 * Note : ces changements sont en mémoire uniquement (perdus au redémarrage
 * de l'application) — ils ne sont pas réécrits dans application.yml. C'est
 * une limitation assumée en v1, documentée dans le README.
 */
@RestController
@RequestMapping("/api/settings")
public class SettingsController {

    private final PortScanDetector portScanDetector;
    private final SynFloodDetector synFloodDetector;

    public SettingsController(PortScanDetector portScanDetector, SynFloodDetector synFloodDetector) {
        this.portScanDetector = portScanDetector;
        this.synFloodDetector = synFloodDetector;
    }

    @GetMapping("/thresholds")
    public ResponseEntity<Map<String, Object>> getThresholds() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("portScanEnabled", portScanDetector.isEnabled());
        result.put("portScanThreshold", portScanDetector.getPortsThreshold());
        result.put("portScanWindowSeconds", portScanDetector.getWindowSeconds());
        result.put("synFloodEnabled", synFloodDetector.isEnabled());
        result.put("synFloodThreshold", synFloodDetector.getSynThreshold());
        result.put("synFloodWindowSeconds", synFloodDetector.getWindowSeconds());
        return ResponseEntity.ok(result);
    }

    @PostMapping("/thresholds")
    public ResponseEntity<Map<String, Object>> updateThresholds(@RequestBody Map<String, Object> body) {
        if (body.containsKey("portScanEnabled")) {
            portScanDetector.setEnabled(Boolean.parseBoolean(body.get("portScanEnabled").toString()));
        }
        if (body.containsKey("portScanThreshold")) {
            portScanDetector.setPortsThreshold(Integer.parseInt(body.get("portScanThreshold").toString()));
        }
        if (body.containsKey("portScanWindowSeconds")) {
            portScanDetector.setWindowSeconds(Integer.parseInt(body.get("portScanWindowSeconds").toString()));
        }
        if (body.containsKey("synFloodEnabled")) {
            synFloodDetector.setEnabled(Boolean.parseBoolean(body.get("synFloodEnabled").toString()));
        }
        if (body.containsKey("synFloodThreshold")) {
            synFloodDetector.setSynThreshold(Integer.parseInt(body.get("synFloodThreshold").toString()));
        }
        if (body.containsKey("synFloodWindowSeconds")) {
            synFloodDetector.setWindowSeconds(Integer.parseInt(body.get("synFloodWindowSeconds").toString()));
        }
        return getThresholds();
    }
}
