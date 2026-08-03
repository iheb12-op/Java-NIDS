package com.jnids.capture;

import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Wrapper simple autour de Pcaps.findAllDevs(), qui interroge libpcap pour
 * obtenir la liste des interfaces réseau visibles par le système
 * (physiques : eth0, wlan0 ; virtuelles : docker0, veth*, lo...).
 */
@Component
public class NetworkInterfaceLister {

    public record InterfaceInfo(String name, String description, List<String> addresses) {}

    public List<InterfaceInfo> listInterfaces() throws PcapNativeException {
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();
        List<InterfaceInfo> result = new ArrayList<>();

        for (PcapNetworkInterface device : devices) {
            List<String> addresses = new ArrayList<>();
            device.getAddresses().forEach(addr -> {
                if (addr.getAddress() != null) {
                    addresses.add(addr.getAddress().getHostAddress());
                }
            });
            result.add(new InterfaceInfo(
                    device.getName(),
                    device.getDescription() != null ? device.getDescription() : "",
                    addresses
            ));
        }
        return result;
    }

    /** Retrouve un PcapNetworkInterface Pcap4J à partir de son nom système (ex: "eth0"). */
    public PcapNetworkInterface findByName(String name) throws PcapNativeException {
        for (PcapNetworkInterface device : Pcaps.findAllDevs()) {
            if (device.getName().equals(name)) {
                return device;
            }
        }
        throw new IllegalArgumentException("Interface réseau introuvable: " + name);
    }
}
