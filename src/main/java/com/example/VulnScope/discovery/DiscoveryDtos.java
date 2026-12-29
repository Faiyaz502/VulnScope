package com.example.VulnScope.discovery;

import java.time.Instant;
import java.util.UUID;
import jakarta.validation.constraints.*;

public final class DiscoveryDtos {
    private DiscoveryDtos() { }
    public record CreateRequest(@NotBlank @Size(max = 2048) String url, @Size(max = 64) String source, @Size(max = 255) String contentType, @Min(100) @Max(599) Integer statusCode) { }
    public record Response(UUID id, UUID targetId, String url, String path, String source, String contentType, Integer statusCode, Instant discoveredAt) { }
    public record CrawlRequest(@NotBlank @Size(max = 2048) String seedUrl, @Min(1) @Max(100) Integer maxPages) { }
    public record CrawlResponse(UUID id, UUID targetId, String seedUrl, String status, int maxPages, int pagesVisited, Instant createdAt, Instant finishedAt, String error) { }
    public record CrawlPageResponse(UUID id, String url, int statusCode, String contentType, String bodySha256, Instant discoveredAt) { }
}
