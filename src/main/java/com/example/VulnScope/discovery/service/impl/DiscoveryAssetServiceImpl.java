package com.example.VulnScope.discovery.service.impl;

import java.net.URI;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import com.example.VulnScope.discovery.DiscoveryDtos;
import com.example.VulnScope.discovery.entity.DiscoveryAsset;
import com.example.VulnScope.discovery.repository.DiscoveryAssetRepository;
import com.example.VulnScope.discovery.service.DiscoveryAssetService;
import com.example.VulnScope.target.entity.Target;
import com.example.VulnScope.target.entity.TargetScope;
import com.example.VulnScope.target.repository.TargetScopeRepository;
import com.example.VulnScope.target.service.TargetService;
import com.example.VulnScope.web.ApiException;
import com.example.VulnScope.identity.AuthenticatedUser;

@Service
public class DiscoveryAssetServiceImpl implements DiscoveryAssetService {
    private final DiscoveryAssetRepository assets;
    private final TargetScopeRepository scopes;
    private final TargetService targets;
    private final int maxAssetsPerTarget;

    public DiscoveryAssetServiceImpl(DiscoveryAssetRepository assets, TargetScopeRepository scopes, TargetService targets,
                                     @Value("${vulnscope.discovery.max-assets-per-target:1000}") int maxAssetsPerTarget) {
        this.assets = assets; this.scopes = scopes; this.targets = targets; this.maxAssetsPerTarget = Math.max(1, maxAssetsPerTarget);
    }

    @Override
    @Transactional
    public DiscoveryDtos.Response record(AuthenticatedUser principal, UUID targetId, DiscoveryDtos.CreateRequest request) {
        Target target = targets.requireScannable(principal, targetId);
        URI uri = normalize(request.url());
        if (!sameOrigin(target, uri)) throw new ApiException(HttpStatus.BAD_REQUEST, "DISCOVERY_URL_OUT_OF_SCOPE", "The discovered URL is outside the authorized target origin.");
        if (!inPathScope(uri.getPath(), scopes.findByTargetId(targetId))) throw new ApiException(HttpStatus.BAD_REQUEST, "DISCOVERY_URL_OUT_OF_SCOPE", "The discovered URL is outside the target path scope.");
        String normalized = uri.toString();
        Optional<DiscoveryAsset> existing = assets.findByTargetIdAndNormalizedUrl(targetId, normalized);
        if (existing.isPresent()) return response(existing.get());
        if (assets.countByTargetId(targetId) >= maxAssetsPerTarget) throw new ApiException(HttpStatus.CONFLICT, "DISCOVERY_BUDGET_EXCEEDED", "The target discovery asset budget has been reached.");
        DiscoveryAsset asset = assets.save(new DiscoveryAsset(UUID.randomUUID(), targetId, normalized, uri.getPath(), source(request.source()), request.contentType(), request.statusCode()));
        return response(asset);
    }

    @Override
    @Transactional(readOnly = true)
    public List<DiscoveryDtos.Response> list(AuthenticatedUser principal, UUID targetId) {
        targets.requireScannable(principal, targetId);
        return assets.findByTargetIdOrderByDiscoveredAtDesc(targetId).stream().map(this::response).toList();
    }

    private DiscoveryDtos.Response response(DiscoveryAsset a) { return new DiscoveryDtos.Response(a.getId(), a.getTargetId(), a.getNormalizedUrl(), a.getPath(), a.getSource(), a.getContentType(), a.getStatusCode(), a.getDiscoveredAt()); }
    private static String source(String source) { return source == null || source.isBlank() ? "crawler" : source.trim(); }
    private static URI normalize(String raw) {
        try {
            URI uri = URI.create(raw.trim());
            if (!List.of("http", "https").contains(uri.getScheme().toLowerCase(Locale.ROOT)) || uri.getHost() == null || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null) throw new IllegalArgumentException();
            String path = uri.getPath() == null || uri.getPath().isBlank() ? "/" : uri.getPath();
            int port = uri.getPort();
            if (("https".equalsIgnoreCase(uri.getScheme()) && port == 443) || ("http".equalsIgnoreCase(uri.getScheme()) && port == 80)) port = -1;
            return new URI(uri.getScheme().toLowerCase(Locale.ROOT), null, uri.getHost().toLowerCase(Locale.ROOT), port, path, null, null);
        } catch (Exception ignored) { throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_DISCOVERY_URL", "Discovered URLs must be public HTTP or HTTPS URLs without queries or fragments."); }
    }
    private static boolean sameOrigin(Target target, URI uri) { return target.getScheme().equalsIgnoreCase(uri.getScheme()) && target.getHostname().equalsIgnoreCase(uri.getHost()) && target.getPort() == effectivePort(uri); }
    private static int effectivePort(URI uri) { return uri.getPort() > 0 ? uri.getPort() : ("https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80); }
    private static boolean inPathScope(String path, List<TargetScope> scopes) {
        List<TargetScope> allowed = scopes.stream().filter(s -> "ALLOW_PATH".equals(s.getScopeType())).toList();
        List<TargetScope> excluded = scopes.stream().filter(s -> "EXCLUDE_PATH".equals(s.getScopeType())).toList();
        if (!allowed.isEmpty() && allowed.stream().noneMatch(s -> path.equals(s.getValue()) || path.startsWith(s.getValue().endsWith("/") ? s.getValue() : s.getValue() + "/"))) return false;
        return excluded.stream().noneMatch(s -> path.equals(s.getValue()) || path.startsWith(s.getValue().endsWith("/") ? s.getValue() : s.getValue() + "/"));
    }
}
