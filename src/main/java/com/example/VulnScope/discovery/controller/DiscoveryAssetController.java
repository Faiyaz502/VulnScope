package com.example.VulnScope.discovery.controller;

import java.util.*;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import com.example.VulnScope.discovery.DiscoveryDtos;
import com.example.VulnScope.discovery.service.DiscoveryAssetService;
import com.example.VulnScope.identity.AuthenticatedUser;

@RestController
@RequestMapping("/api/v1/targets/{targetId}/discovery-assets")
public class DiscoveryAssetController {
    private final DiscoveryAssetService assets;
    public DiscoveryAssetController(DiscoveryAssetService assets) { this.assets = assets; }
    @GetMapping public List<DiscoveryDtos.Response> list(@AuthenticationPrincipal AuthenticatedUser principal, @PathVariable UUID targetId) { return assets.list(principal, targetId); }
    @PostMapping public DiscoveryDtos.Response record(@AuthenticationPrincipal AuthenticatedUser principal, @PathVariable UUID targetId, @Valid @RequestBody DiscoveryDtos.CreateRequest request) { return assets.record(principal, targetId, request); }
}
