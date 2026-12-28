package com.example.VulnScope.discovery;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import com.example.VulnScope.discovery.entity.*;
import com.example.VulnScope.discovery.repository.*;
import com.example.VulnScope.discovery.service.CrawlFetcher;
import com.example.VulnScope.discovery.service.impl.CrawlServiceImpl;
import com.example.VulnScope.finding.service.CrawlFindingAnalyzer;
import com.example.VulnScope.identity.*;
import com.example.VulnScope.target.entity.Target;
import com.example.VulnScope.target.repository.TargetScopeRepository;
import com.example.VulnScope.target.service.TargetService;

class CrawlServiceTest {
    private CrawlRunRepository runs;
    private CrawlPageRepository pages;
    private TargetService targets;
    private TargetScopeRepository scopes;
    private CrawlFetcher fetcher; private CrawlFindingAnalyzer analyzer;
    private CrawlServiceImpl service;
    private UUID targetId;
    private AuthenticatedUser principal;
    private Target target;

    @BeforeEach
    void setUp() {
        runs = mock(CrawlRunRepository.class); pages = mock(CrawlPageRepository.class); targets = mock(TargetService.class); scopes = mock(TargetScopeRepository.class); fetcher = mock(CrawlFetcher.class); analyzer = mock(CrawlFindingAnalyzer.class);
        service = new CrawlServiceImpl(runs, pages, targets, scopes, fetcher, analyzer);
        targetId = UUID.randomUUID(); principal = new AuthenticatedUser(UUID.randomUUID(), UUID.randomUUID(), Role.OWNER);
        target = new Target(targetId, principal.organizationId(), "https://example.com/", "example.com", "https", 443, Instant.now().plusSeconds(3600)); target.verify();
        when(targets.requireScannable(principal, targetId)).thenReturn(target); when(scopes.findByTargetId(targetId)).thenReturn(List.of()); when(runs.save(any(CrawlRun.class))).thenAnswer(i -> i.getArgument(0)); when(pages.save(any(CrawlPage.class))).thenAnswer(i -> i.getArgument(0));
    }

    @Test
    void crawlRespectsRobotsAndExtractsInScopeLinks() {
        when(fetcher.fetch(any())).thenAnswer(invocation -> {
            String url = invocation.<java.net.URI>getArgument(0).toString();
            if (url.endsWith("/robots.txt")) return new CrawlFetcher.FetchedPage(200, "text/plain", "User-agent: *\nDisallow: /private");
            if (url.equals("https://example.com/")) return new CrawlFetcher.FetchedPage(200, "text/html", "<a href='/next'>next</a><a href='/private/x'>blocked</a>");
            return new CrawlFetcher.FetchedPage(200, "text/plain", "ok");
        });
        DiscoveryDtos.CrawlResponse response = service.start(principal, targetId, new DiscoveryDtos.CrawlRequest("https://example.com/", 5));
        assertEquals("COMPLETED", response.status()); assertEquals(2, response.pagesVisited()); verify(fetcher, times(3)).fetch(any());
    }

    @Test
    void crawlRunPagesAreTenantProtected() {
        UUID runId = UUID.randomUUID(); CrawlRun run = new CrawlRun(runId, principal.organizationId(), targetId, "https://example.com/", 1);
        when(runs.findById(runId)).thenReturn(Optional.of(run));
        assertEquals(runId, service.get(principal, runId).id());
        AuthenticatedUser other = new AuthenticatedUser(UUID.randomUUID(), UUID.randomUUID(), Role.OWNER);
        assertThrows(RuntimeException.class, () -> service.get(other, runId));
    }
}
