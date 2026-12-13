package com.example.VulnScope.discovery.controller;

import java.util.*;
import java.util.concurrent.*;
import jakarta.validation.Valid;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import org.springframework.web.bind.annotation.*;
import com.example.VulnScope.discovery.DiscoveryDtos;
import com.example.VulnScope.discovery.service.CrawlService;
import com.example.VulnScope.identity.AuthenticatedUser;

@RestController
@RequestMapping("/api/v1/targets/{targetId}/crawl-runs")
public class CrawlController {
    private final CrawlService crawls;
    private final ScheduledExecutorService progressExecutor = Executors.newScheduledThreadPool(2, r -> {
        Thread thread = new Thread(r, "crawl-progress-stream");
        thread.setDaemon(true);
        return thread;
    });
    public CrawlController(CrawlService crawls) { this.crawls = crawls; }
    @PostMapping public DiscoveryDtos.CrawlResponse start(@AuthenticationPrincipal AuthenticatedUser principal, @PathVariable UUID targetId, @Valid @RequestBody DiscoveryDtos.CrawlRequest request) { return crawls.start(principal, targetId, request); }
    @GetMapping("/{runId}") public DiscoveryDtos.CrawlResponse get(@AuthenticationPrincipal AuthenticatedUser principal, @PathVariable UUID targetId, @PathVariable UUID runId) { return crawls.get(principal, runId); }
    @GetMapping("/{runId}/pages") public List<DiscoveryDtos.CrawlPageResponse> pages(@AuthenticationPrincipal AuthenticatedUser principal, @PathVariable UUID targetId, @PathVariable UUID runId) { return crawls.pages(principal, runId); }
    @GetMapping(value = "/{runId}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter events(@AuthenticationPrincipal AuthenticatedUser principal, @PathVariable UUID targetId, @PathVariable UUID runId) {
        crawls.get(principal, runId);
        SseEmitter emitter = new SseEmitter(65_000L);
        ScheduledFuture<?> task = progressExecutor.scheduleAtFixedRate(() -> {
            try {
                DiscoveryDtos.CrawlResponse state = crawls.get(principal, runId);
                emitter.send(SseEmitter.event().name("crawl-progress").data(state));
                if ("COMPLETED".equals(state.status()) || "FAILED".equals(state.status())) {
                    emitter.complete();
                }
            } catch (Exception error) {
                emitter.completeWithError(error);
            }
        }, 0, 1, TimeUnit.SECONDS);
        emitter.onCompletion(() -> task.cancel(false));
        emitter.onTimeout(() -> task.cancel(false));
        emitter.onError(error -> task.cancel(false));
        return emitter;
    }
}
