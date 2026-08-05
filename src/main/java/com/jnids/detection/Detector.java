package com.jnids.detection;

import com.jnids.alert.Alert;
import com.jnids.analyzer.TrafficAnalyzer;
import com.jnids.parser.PacketEvent;

import java.util.Optional;


public interface Detector {


    Optional<Alert> evaluate(PacketEvent event, TrafficAnalyzer analyzer);

    String name();
}
