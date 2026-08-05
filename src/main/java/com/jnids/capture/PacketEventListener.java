package com.jnids.capture;

import com.jnids.parser.PacketEvent;


@FunctionalInterface
public interface PacketEventListener {
    void onPacket(PacketEvent event);
}
