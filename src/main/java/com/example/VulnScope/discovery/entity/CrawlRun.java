package com.example.VulnScope.discovery.entity;

import java.time.Instant;
import java.util.UUID;
import jakarta.persistence.*;

@Entity
@Table(name = "crawl_runs")
public class CrawlRun {
    @Id private UUID id;
    @Column(name = "organization_id", nullable = false) private UUID organizationId;
    @Column(name = "target_id", nullable = false) private UUID targetId;
    @Column(name = "seed_url", nullable = false, length = 2048) private String seedUrl;
    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 32) private CrawlRunStatus status;
    @Column(name = "max_pages", nullable = false) private int maxPages;
    @Column(name = "pages_visited", nullable = false) private int pagesVisited;
    @Column(name = "created_at", nullable = false) private Instant createdAt;
    @Column(name = "finished_at") private Instant finishedAt;
    @Column(length = 512) private String error;
    protected CrawlRun() { }
    public CrawlRun(UUID id, UUID organizationId, UUID targetId, String seedUrl, int maxPages) { this.id=id; this.organizationId=organizationId; this.targetId=targetId; this.seedUrl=seedUrl; this.maxPages=maxPages; this.status=CrawlRunStatus.QUEUED; this.createdAt=Instant.now(); }
    public UUID getId() { return id; } public UUID getOrganizationId() { return organizationId; } public UUID getTargetId() { return targetId; } public String getSeedUrl() { return seedUrl; } public CrawlRunStatus getStatus() { return status; } public int getMaxPages() { return maxPages; } public int getPagesVisited() { return pagesVisited; } public Instant getCreatedAt() { return createdAt; } public Instant getFinishedAt() { return finishedAt; } public String getError() { return error; }
    public void start() { status=CrawlRunStatus.RUNNING; }
    public void visited() { pagesVisited++; }
    public void complete() { status=CrawlRunStatus.COMPLETED; finishedAt=Instant.now(); }
    public void fail(String reason) { status=CrawlRunStatus.FAILED; error=reason == null ? "Crawl failed" : reason.substring(0, Math.min(512, reason.length())); finishedAt=Instant.now(); }
}
