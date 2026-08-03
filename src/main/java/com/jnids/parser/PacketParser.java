package com.jnids.parser;

import org.pcap4j.packet.*;
import org.pcap4j.util.MacAddress;

import java.time.Instant;

/**
 * PacketParser applique la connaissance du modèle OSI pour "désencapsuler"
 * un paquet brut capturé sur le fil.
 *
 * Rappel théorique (couches traversées, de la plus basse à la plus haute) :
 *
 *   Ethernet Frame (couche 2 - liaison)
 *       en-tête : MAC source, MAC destination, EtherType (0x0800=IPv4, 0x0806=ARP)
 *       |
 *       v
 *   IP Packet (couche 3 - réseau)  [uniquement si EtherType = IPv4]
 *       en-tête : IP source, IP destination, protocole encapsulé (TCP=6, UDP=17, ICMP=1)
 *       |
 *       v
 *   TCP / UDP / ICMP (couche 4 - transport, ou couche 3 pour ICMP)
 *       TCP : port source, port destination, flags (SYN, ACK, FIN, RST...)
 *       UDP : port source, port destination
 *       ICMP : type/code (ex: echo request/reply = ping)
 *
 * ARP est un cas particulier : ce n'est pas de l'IP, c'est un protocole de
 * couche 2/3 qui sert à résoudre une IP en adresse MAC. Il transite
 * directement dans une trame Ethernet (EtherType = 0x0806), sans passer par IP.
 * C'est pourquoi on le traite en parallèle de la branche IP ci-dessous.
 */
public class PacketParser {

    /**
     * Transforme un paquet Pcap4J en PacketEvent, ou retourne null si le
     * paquet ne contient aucune information exploitable (ex: trame Ethernet
     * pure sans charge utile connue).
     */
    public PacketEvent parse(Packet rawPacket, int wireLength) {
        if (rawPacket == null) {
            return null;
        }

        EthernetPacket ethernetPacket = rawPacket.get(EthernetPacket.class);
        String srcMac = null;
        String dstMac = null;
        if (ethernetPacket != null) {
            EthernetPacket.EthernetHeader ethHeader = ethernetPacket.getHeader();
            MacAddress srcMacAddr = ethHeader.getSrcAddr();
            MacAddress dstMacAddr = ethHeader.getDstAddr();
            srcMac = srcMacAddr != null ? srcMacAddr.toString() : null;
            dstMac = dstMacAddr != null ? dstMacAddr.toString() : null;
        }

        // --- Cas ARP ---
        ArpPacket arpPacket = rawPacket.get(ArpPacket.class);
        if (arpPacket != null) {
            ArpPacket.ArpHeader arpHeader = arpPacket.getHeader();
            String senderIp = arpHeader.getSrcProtocolAddr().getHostAddress();
            String senderMac = arpHeader.getSrcHardwareAddr().toString();
            String targetIp = arpHeader.getDstProtocolAddr().getHostAddress();

            return new PacketEvent(
                    Instant.now(),
                    srcMac, dstMac,
                    senderIp, targetIp,
                    "ARP",
                    null, null,
                    false, false,
                    wireLength,
                    senderIp, senderMac
            );
        }

        // --- Cas IPv4 (TCP / UDP / ICMP) ---
        IpV4Packet ipV4Packet = rawPacket.get(IpV4Packet.class);
        if (ipV4Packet != null) {
            IpV4Packet.IpV4Header ipHeader = ipV4Packet.getHeader();
            String srcIp = ipHeader.getSrcAddr().getHostAddress();
            String dstIp = ipHeader.getDstAddr().getHostAddress();

            TcpPacket tcpPacket = rawPacket.get(TcpPacket.class);
            if (tcpPacket != null) {
                TcpPacket.TcpHeader tcpHeader = tcpPacket.getHeader();
                int srcPort = tcpHeader.getSrcPort().valueAsInt();
                int dstPort = tcpHeader.getDstPort().valueAsInt();
                boolean syn = tcpHeader.getSyn();
                boolean ack = tcpHeader.getAck();

                return new PacketEvent(
                        Instant.now(),
                        srcMac, dstMac,
                        srcIp, dstIp,
                        "TCP",
                        srcPort, dstPort,
                        syn, ack,
                        wireLength,
                        null, null
                );
            }

            UdpPacket udpPacket = rawPacket.get(UdpPacket.class);
            if (udpPacket != null) {
                UdpPacket.UdpHeader udpHeader = udpPacket.getHeader();
                int srcPort = udpHeader.getSrcPort().valueAsInt();
                int dstPort = udpHeader.getDstPort().valueAsInt();

                return new PacketEvent(
                        Instant.now(),
                        srcMac, dstMac,
                        srcIp, dstIp,
                        "UDP",
                        srcPort, dstPort,
                        false, false,
                        wireLength,
                        null, null
                );
            }

            IcmpV4CommonPacket icmpPacket = rawPacket.get(IcmpV4CommonPacket.class);
            if (icmpPacket != null) {
                return new PacketEvent(
                        Instant.now(),
                        srcMac, dstMac,
                        srcIp, dstIp,
                        "ICMP",
                        null, null,
                        false, false,
                        wireLength,
                        null, null
                );
            }

            // IP connu mais protocole de transport non géré explicitement (ex: GRE, ESP...)
            return new PacketEvent(
                    Instant.now(),
                    srcMac, dstMac,
                    srcIp, dstIp,
                    "OTHER",
                    null, null,
                    false, false,
                    wireLength,
                    null, null
            );
        }

        // Ni ARP, ni IPv4 : on ignore (IPv6, STP, etc. - hors périmètre v1)
        return null;
    }
}
