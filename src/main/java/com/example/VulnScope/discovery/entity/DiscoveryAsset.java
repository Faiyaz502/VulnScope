package com.example.VulnScope.discovery.entity;

import java.time.Instant;
import java.util.UUID;
import jakarta.persistence.*;

@Entity
@Table(name = "discovery_assets", uniqueConstraints = @UniqueConstraint(name = "uq_discovery_asset_target_url", columnNames = {"target_id", "normalized_url"}))
public class DiscoveryAsset {
    @Id private UUID id;
    @Column(name = "target_id", nullable = false) private UUID targetId;
    @Column(name = "normalized_url", nullable = false, length = 2048) private String normalizedUrl;
    @Column(nullable = false, length = 2048) private String path;
    @Column(nullable = false, length = 64) private String source;
    @Column(name = "content_type", length = 255) private String contentType;
    @Column(name = "status_code") private Integer statusCode;
    @Column(name = "discovered_at", nullable = false) private Instant discoveredAt;

    protected DiscoveryAsset() { }
    public DiscoveryAsset(UUID id, UUID targetId, String normalizedUrl, String path, String source, String contentType, Integer statusCode) {
        this.id = id; this.targetId = targetId; this.normalizedUrl = normalizedUrl; this.path = path; this.source = source;
        this.contentType = contentType; this.statusCode = statusCode; this.discoveredAt = Instant.now();
    }
    public UUID getId() { return id; }
    public UUID getTargetId() { return targetId; }
    public String getNormalizedUrl() { return normalizedUrl; }
    public String getPath() { return path; }
    public String getSource() { return source; }
    public String getContentType() { return contentType; }
    public Integer getStatusCode() { return statusCode; }
    public Instant getDiscoveredAt() { return discoveredAt; }
}
