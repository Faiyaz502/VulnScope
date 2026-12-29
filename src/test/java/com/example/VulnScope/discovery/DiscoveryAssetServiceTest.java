package com.example.VulnScope.discovery;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import com.example.VulnScope.discovery.entity.DiscoveryAsset;
import com.example.VulnScope.discovery.repository.DiscoveryAssetRepository;
import com.example.VulnScope.discovery.service.impl.DiscoveryAssetServiceImpl;
import com.example.VulnScope.identity.*;
import com.example.VulnScope.target.entity.*;
import com.example.VulnScope.target.repository.TargetScopeRepository;
import com.example.VulnScope.target.service.TargetService;
import com.example.VulnScope.web.ApiException;

class DiscoveryAssetServiceTest {
    private DiscoveryAssetRepository assets;
    private TargetScopeRepository scopes;
    private TargetService targets;
    private DiscoveryAssetServiceImpl service;
    private UUID targetId;
    private AuthenticatedUser principal;
    private Target target;

    @BeforeEach
    void setUp() {
        assets = mock(DiscoveryAssetRepository.class);
        scopes = mock(TargetScopeRepository.class);
        targets = mock(TargetService.class);
        service = new DiscoveryAssetServiceImpl(assets, scopes, targets, 2);
        targetId = UUID.randomUUID();
        principal = new AuthenticatedUser(UUID.randomUUID(), UUID.randomUUID(), Role.OWNER);
        target = new Target(targetId, principal.organizationId(), "https://example.com/", "example.com", "https", 443, Instant.now().plusSeconds(3600));
        target.verify();
        when(targets.requireScannable(principal, targetId)).thenReturn(target);
        when(scopes.findByTargetId(targetId)).thenReturn(List.of());
        when(assets.countByTargetId(targetId)).thenReturn(0L);
        when(assets.save(any(DiscoveryAsset.class))).thenAnswer(invocation -> invocation.getArgument(0));
    }

    @Test
    void normalizesAndDeduplicatesSameOriginAssets() {
        DiscoveryDtos.CreateRequest request = new DiscoveryDtos.CreateRequest("HTTPS://EXAMPLE.COM/a", "crawler", "text/html", 200);
        when(assets.findByTargetIdAndNormalizedUrl(targetId, "https://example.com/a")).thenReturn(Optional.empty());
        DiscoveryDtos.Response created = service.record(principal, targetId, request);
        assertEquals("https://example.com/a", created.url());
        verify(assets).save(any(DiscoveryAsset.class));

        DiscoveryAsset existing = new DiscoveryAsset(UUID.randomUUID(), targetId, "https://example.com/a", "/a", "crawler", "text/html", 200);
        when(assets.findByTargetIdAndNormalizedUrl(targetId, "https://example.com/a")).thenReturn(Optional.of(existing));
        assertEquals(existing.getId(), service.record(principal, targetId, request).id());
    }

    @Test
    void rejectsOtherOriginsAndExcludedPaths() {
        assertThrows(ApiException.class, () -> service.record(principal, targetId, new DiscoveryDtos.CreateRequest("https://other.example/a", null, null, null)));
        when(scopes.findByTargetId(targetId)).thenReturn(List.of(new TargetScope(UUID.randomUUID(), targetId, "EXCLUDE_PATH", "/admin")));
        assertThrows(ApiException.class, () -> service.record(principal, targetId, new DiscoveryDtos.CreateRequest("https://example.com/admin/x", null, null, null)));
    }

    @Test
    void enforcesAssetBudget() {
        when(assets.countByTargetId(targetId)).thenReturn(2L);
        assertThrows(ApiException.class, () -> service.record(principal, targetId, new DiscoveryDtos.CreateRequest("https://example.com/a", null, null, null)));
    }
}
