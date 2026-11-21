package com.example.VulnScope.target;

import java.time.Instant;
import java.util.UUID;
import jakarta.persistence.*;

@Entity
@Table(name = "targets")
public class Target {
    @Id private UUID id;
    @Column(name = "organization_id", nullable = false) private UUID organizationId;
    @Column(nullable = false, length = 2048) private String baseUrl;
    @Column(nullable = false, length = 255) private String hostname;
    @Column(nullable = false, length = 16) private String scheme;
    @Column(nullable = false) private int port;
    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 32) private TargetStatus status;
    @Column(name = "authorization_expires_at", nullable = false) private Instant authorizationExpiresAt;
    @Column(name = "verified_at") private Instant verifiedAt;
    @Column(name = "created_at", nullable = false) private Instant createdAt;
    @Column(name = "updated_at", nullable = false) private Instant updatedAt;
    protected Target() { }
    public Target(UUID id, UUID organizationId, String baseUrl, String hostname, String scheme, int port, Instant authorizationExpiresAt) {
        this.id=id; this.organizationId=organizationId; this.baseUrl=baseUrl; this.hostname=hostname; this.scheme=scheme; this.port=port;
        this.authorizationExpiresAt=authorizationExpiresAt; this.status=TargetStatus.PENDING_VERIFICATION; this.createdAt=Instant.now(); this.updatedAt=this.createdAt;
    }
    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public String getBaseUrl() { return baseUrl; }
    public String getHostname() { return hostname; }
    public String getScheme() { return scheme; }
    public int getPort() { return port; }
    public TargetStatus getStatus() { return status; }
    public Instant getAuthorizationExpiresAt() { return authorizationExpiresAt; }
    public Instant getVerifiedAt() { return verifiedAt; }
    public boolean isScannable(Instant now) { return status == TargetStatus.VERIFIED && authorizationExpiresAt.isAfter(now); }
    public void verify() { status=TargetStatus.VERIFIED; verifiedAt=Instant.now(); updatedAt=Instant.now(); }
    public void expireIfNeeded(Instant now) { if (authorizationExpiresAt.isBefore(now) && status == TargetStatus.VERIFIED) { status=TargetStatus.EXPIRED; updatedAt=now; } }
}
