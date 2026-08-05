package com.jnids.parser;

import org.pcap4j.packet.*;
import org.pcap4j.util.MacAddress;

import java.time.Instant;


public class PacketParser {

   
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
