package com.jnids.analyzer;

import com.jnids.parser.PacketEvent;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.ReentrantLock;


@Component
public class TrafficAnalyzer {

    @Value("${jnids.analyzer.window-seconds:15}")
    private int windowSeconds;

    private final Map<String, Deque<PacketEvent>> eventsBySourceIp = new ConcurrentHashMap<>();

    private final Map<String, String> arpTable = new ConcurrentHashMap<>();

    private final ReentrantLock pruneLock = new ReentrantLock();

    public void record(PacketEvent event) {
        if (event.sourceIp() == null) {
            return;
        }
        eventsBySourceIp
                .computeIfAbsent(event.sourceIp(), k -> new java.util.concurrent.ConcurrentLinkedDeque<>())
                .addLast(event);
        pruneOld(event.sourceIp());
    }

    private void pruneOld(String sourceIp) {
        Deque<PacketEvent> deque = eventsBySourceIp.get(sourceIp);
        if (deque == null) return;
        Instant cutoff = Instant.now().minusSeconds(windowSeconds);
        while (!deque.isEmpty() && deque.peekFirst().timestamp().isBefore(cutoff)) {
            deque.pollFirst();
        }
    }

  
    public int distinctDestPorts(String sourceIp, int lastSeconds) {
        return (int) recentEvents(sourceIp, lastSeconds).stream()
                .filter(e -> e.destPort() != null)
                .filter(e -> !"TCP".equals(e.protocol()) || (e.synFlag() && !e.ackFlag()))
                .map(PacketEvent::destPort)
                .distinct()
                .count();
    }

    public long countSynWithoutAck(String sourceIp, int lastSeconds) {
        return recentEvents(sourceIp, lastSeconds).stream()
                .filter(e -> "TCP".equals(e.protocol()) && e.synFlag() && !e.ackFlag())
                .count();
    }

    public long countSynAck(String sourceIp, int lastSeconds) {
        return recentEvents(sourceIp, lastSeconds).stream()
                .filter(e -> "TCP".equals(e.protocol()) && e.synFlag() && e.ackFlag())
                .count();
    }

    private List<PacketEvent> recentEvents(String sourceIp, int lastSeconds) {
        Deque<PacketEvent> deque = eventsBySourceIp.get(sourceIp);
        if (deque == null) return Collections.emptyList();
        Instant cutoff = Instant.now().minusSeconds(lastSeconds);
        List<PacketEvent> result = new ArrayList<>();
        for (PacketEvent e : deque) {
            if (!e.timestamp().isBefore(cutoff)) {
                result.add(e);
            }
        }
        return result;
    }


    public String updateArpTableAndCheckChange(String ip, String newMac) {
        String previousMac = arpTable.get(ip);
        arpTable.put(ip, newMac);
        if (previousMac != null && !previousMac.equalsIgnoreCase(newMac)) {
            return previousMac;
        }
        return null;
    }

    public Map<String, String> getArpTableSnapshot() {
        return new HashMap<>(arpTable);
    }

    public Set<String> getActiveSourceIps() {
        return new HashSet<>(eventsBySourceIp.keySet());
    }
}
