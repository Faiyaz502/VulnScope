package com.example.VulnScope.discovery.service;

import java.util.List;
import java.util.UUID;
import com.example.VulnScope.discovery.DiscoveryDtos;
import com.example.VulnScope.identity.AuthenticatedUser;

public interface DiscoveryAssetService {
    DiscoveryDtos.Response record(AuthenticatedUser principal, UUID targetId, DiscoveryDtos.CreateRequest request);
    List<DiscoveryDtos.Response> list(AuthenticatedUser principal, UUID targetId);
}
