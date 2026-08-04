package com.jnids.alert;

import java.time.Instant;

public record Alert(
        Long id,               
        String attackType,     
        String sourceIp,
        String destinationIp,    
        Severity severity,
        Instant timestamp,
        String details           
) {
   
    public static Alert of(String attackType, String sourceIp, String destinationIp,
                            Severity severity, String details) {
        return new Alert(null, attackType, sourceIp, destinationIp, severity, Instant.now(), details);
    }
}
