package com.example.VulnScope.discovery.entity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.UUID;
import jakarta.persistence.*;
import com.example.VulnScope.evidence.entity.EvidenceContentEncryptionConverter;

@Entity
@Table(name = "crawl_pages", uniqueConstraints = @UniqueConstraint(name = "uq_crawl_page_run_url", columnNames = {"crawl_run_id", "normalized_url"}))
public class CrawlPage {
    @Id private UUID id;
    @Column(name = "crawl_run_id", nullable = false) private UUID crawlRunId;
    @Column(name = "normalized_url", nullable = false, length = 2048) private String normalizedUrl;
    @Column(name = "status_code", nullable = false) private int statusCode;
    @Column(name = "content_type", length = 255) private String contentType;
    @Convert(converter = EvidenceContentEncryptionConverter.class) @Column(nullable = false, columnDefinition = "text") private String body;
    @Column(name = "body_sha256", nullable = false, length = 64) private String bodySha256;
    @Column(name = "discovered_at", nullable = false) private Instant discoveredAt;
    protected CrawlPage() { }
    public CrawlPage(UUID id, UUID crawlRunId, String url, int statusCode, String contentType, String body) { this.id=id; this.crawlRunId=crawlRunId; this.normalizedUrl=url; this.statusCode=statusCode; this.contentType=contentType; this.body=body; this.bodySha256=sha256(body); this.discoveredAt=Instant.now(); }
    public UUID getId() { return id; } public UUID getCrawlRunId() { return crawlRunId; } public String getNormalizedUrl() { return normalizedUrl; } public int getStatusCode() { return statusCode; } public String getContentType() { return contentType; } public String getBody() { return body; } public String getBodySha256() { return bodySha256; } public Instant getDiscoveredAt() { return discoveredAt; }
    private static String sha256(String value) { try { byte[] d=MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)); StringBuilder s=new StringBuilder(); for(byte b:d)s.append(String.format("%02x",b)); return s.toString(); } catch(Exception e){throw new IllegalStateException(e);} }
}
