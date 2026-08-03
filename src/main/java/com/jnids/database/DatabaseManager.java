package com.jnids.database;

import com.jnids.alert.Alert;
import com.jnids.alert.Severity;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.File;
import java.sql.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * DatabaseManager encapsule toute la persistance SQLite du projet.
 *
 * Pourquoi SQLite ? C'est une base de données EMBARQUÉE : pas de serveur à
 * installer ni administrer, tout est stocké dans un unique fichier
 * (database/nids.db). Idéal pour un outil autonome distribué en jar unique
 * ou en conteneur Docker minimal. Le driver JDBC pur-Java (org.xerial:sqlite-jdbc)
 * ne nécessite même pas d'installation système.
 *
 * On utilise volontairement du JDBC "brut" (pas de JPA/Hibernate) : c'est un
 * choix pédagogique pour bien comprendre SQL, les PreparedStatement (et la
 * protection contre l'injection SQL qu'ils offrent), et le cycle de vie
 * d'une Connection — des compétences transférables à n'importe quelle stack.
 */
@Component
public class DatabaseManager {

    private static final Logger log = LoggerFactory.getLogger(DatabaseManager.class);

    @Value("${jnids.database.path:database/nids.db}")
    private String databasePath;

    private String jdbcUrl;

    @PostConstruct
    public void init() {
        File dbFile = new File(databasePath);
        File parentDir = dbFile.getParentFile();
        if (parentDir != null && !parentDir.exists()) {
            parentDir.mkdirs();
        }
        this.jdbcUrl = "jdbc:sqlite:" + databasePath;
        createSchema();
        log.info("Base de données SQLite initialisée: {}", databasePath);
    }

    private Connection getConnection() throws SQLException {
        return DriverManager.getConnection(jdbcUrl);
    }

    private void createSchema() {
        String sql = """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attack_type TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                severity TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                details TEXT
            )
            """;
        try (Connection conn = getConnection();
             Statement stmt = conn.createStatement()) {
            stmt.execute(sql);
        } catch (SQLException e) {
            log.error("Erreur lors de la création du schéma SQLite", e);
            throw new RuntimeException(e);
        }
    }

    /**
     * Insère une alerte et retourne l'objet complété avec l'id généré par
     * SQLite (AUTOINCREMENT). L'utilisation de PreparedStatement empêche
     * toute injection SQL : les valeurs sont passées comme paramètres liés
     * (?), jamais concaténées directement dans la requête.
     */
    public Alert insertAlert(Alert alert) {
        String sql = """
            INSERT INTO alerts (attack_type, source_ip, destination_ip, severity, timestamp, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """;
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {

            ps.setString(1, alert.attackType());
            ps.setString(2, alert.sourceIp());
            ps.setString(3, alert.destinationIp());
            ps.setString(4, alert.severity().name());
            ps.setString(5, alert.timestamp().toString());
            ps.setString(6, alert.details());
            ps.executeUpdate();

            try (ResultSet keys = ps.getGeneratedKeys()) {
                Long generatedId = keys.next() ? keys.getLong(1) : null;
                return new Alert(generatedId, alert.attackType(), alert.sourceIp(),
                        alert.destinationIp(), alert.severity(), alert.timestamp(), alert.details());
            }
        } catch (SQLException e) {
            log.error("Erreur lors de l'insertion d'une alerte en base", e);
            return alert;
        }
    }

    public List<Alert> getAllAlerts() {
        String sql = "SELECT * FROM alerts ORDER BY timestamp DESC";
        List<Alert> alerts = new ArrayList<>();
        try (Connection conn = getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            while (rs.next()) {
                alerts.add(mapRow(rs));
            }
        } catch (SQLException e) {
            log.error("Erreur lors de la lecture des alertes", e);
        }
        return alerts;
    }

    /** Recherche paramétrable : chaque critère est optionnel (null = ignoré). */
    public List<Alert> searchAlerts(String attackType, String sourceIp, Severity severity, int limit) {
        StringBuilder sql = new StringBuilder("SELECT * FROM alerts WHERE 1=1");
        List<Object> params = new ArrayList<>();

        if (attackType != null && !attackType.isBlank()) {
            sql.append(" AND attack_type = ?");
            params.add(attackType);
        }
        if (sourceIp != null && !sourceIp.isBlank()) {
            sql.append(" AND source_ip = ?");
            params.add(sourceIp);
        }
        if (severity != null) {
            sql.append(" AND severity = ?");
            params.add(severity.name());
        }
        sql.append(" ORDER BY timestamp DESC LIMIT ?");
        params.add(limit);

        List<Alert> alerts = new ArrayList<>();
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql.toString())) {
            for (int i = 0; i < params.size(); i++) {
                ps.setObject(i + 1, params.get(i));
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    alerts.add(mapRow(rs));
                }
            }
        } catch (SQLException e) {
            log.error("Erreur lors de la recherche d'alertes", e);
        }
        return alerts;
    }

    public long countAlerts() {
        String sql = "SELECT COUNT(*) FROM alerts";
        try (Connection conn = getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            return rs.next() ? rs.getLong(1) : 0;
        } catch (SQLException e) {
            log.error("Erreur lors du comptage des alertes", e);
            return 0;
        }
    }

    private Alert mapRow(ResultSet rs) throws SQLException {
        return new Alert(
                rs.getLong("id"),
                rs.getString("attack_type"),
                rs.getString("source_ip"),
                rs.getString("destination_ip"),
                Severity.valueOf(rs.getString("severity")),
                Instant.parse(rs.getString("timestamp")),
                rs.getString("details")
        );
    }
}
