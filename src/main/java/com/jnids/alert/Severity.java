package com.jnids.alert;

/**
 * Niveaux de sévérité, du plus faible au plus critique.
 * Convention proche de celle utilisée dans les vrais SOC (SIEM type Splunk/QRadar).
 */
public enum Severity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
}
