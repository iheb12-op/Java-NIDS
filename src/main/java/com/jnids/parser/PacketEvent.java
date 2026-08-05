package com.jnids.parser;

import java.time.Instant;


public record PacketEvent(
        Instant timestamp,
        String sourceMac,
        String destMac,
        String sourceIp,
        String destIp,
        String protocol,      
        Integer sourcePort,    
        Integer destPort,      
        boolean synFlag,
        boolean ackFlag,
        int length,            
        String arpSenderIp,    
        String arpSenderMac    
) {

    public String toDisplayString() {
        StringBuilder sb = new StringBuilder();
        sb.append("[PACKET]\n");
        sb.append(" SRC IP: ").append(sourceIp != null ? sourceIp : "-").append("\n");
        sb.append(" DST IP: ").append(destIp != null ? destIp : "-").append("\n");
        sb.append(" Protocol: ").append(protocol).append("\n");
        if (sourcePort != null) sb.append(" SRC PORT: ").append(sourcePort).append("\n");
        if (destPort != null) sb.append(" DST PORT: ").append(destPort).append("\n");
        return sb.toString();
    }
}
