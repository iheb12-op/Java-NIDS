package com.jnids.web;

import com.jnids.capture.NetworkInterfaceLister;
import com.jnids.capture.PacketCaptureService;
import org.pcap4j.core.PcapNativeException;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * Expose le pilotage de la capture réseau au dashboard (démarrage/arrêt,
 * liste des interfaces disponibles, statut courant).
 *
 * Note sécurité : dans un vrai produit, ces endpoints devraient être
 * protégés par authentification (Spring Security) — hors périmètre v1,
 * documenté comme amélioration future (Phase 9 / README limitations).
 */
@RestController
@RequestMapping("/api/capture")
public class CaptureController {

    private final PacketCaptureService captureService;
    private final NetworkInterfaceLister interfaceLister;

    public CaptureController(PacketCaptureService captureService, NetworkInterfaceLister interfaceLister) {
        this.captureService = captureService;
        this.interfaceLister = interfaceLister;
    }

    @GetMapping("/interfaces")
    public ResponseEntity<?> listInterfaces() {
        try {
            List<NetworkInterfaceLister.InterfaceInfo> interfaces = interfaceLister.listInterfaces();
            return ResponseEntity.ok(interfaces);
        } catch (PcapNativeException e) {
            return ResponseEntity.internalServerError()
                    .body(Map.of("error", "Impossible de lister les interfaces: " + e.getMessage()));
        }
    }

    @PostMapping("/start")
    public ResponseEntity<?> startCapture(@RequestBody Map<String, String> body) {
        String interfaceName = body.get("interfaceName");
        if (interfaceName == null || interfaceName.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "interfaceName requis"));
        }
        try {
            captureService.start(interfaceName);
            return ResponseEntity.ok(Map.of(
                    "status", "started",
                    "interface", interfaceName
            ));
        } catch (PcapNativeException e) {
            return ResponseEntity.internalServerError().body(Map.of(
                    "error", "Erreur d'ouverture de l'interface (droits insuffisants ? voir setcap)",
                    "detail", e.getMessage()
            ));
        } catch (IllegalStateException e) {
            return ResponseEntity.status(409).body(Map.of("error", e.getMessage()));
        }
    }

    @PostMapping("/stop")
    public ResponseEntity<?> stopCapture() {
        captureService.stop();
        return ResponseEntity.ok(Map.of("status", "stopped"));
    }

    @GetMapping("/status")
    public ResponseEntity<?> status() {
        return ResponseEntity.ok(Map.of(
                "running", captureService.isRunning(),
                "interface", captureService.getCurrentInterface() != null ? captureService.getCurrentInterface() : "",
                "packetCount", captureService.getPacketCount()
        ));
    }
}
