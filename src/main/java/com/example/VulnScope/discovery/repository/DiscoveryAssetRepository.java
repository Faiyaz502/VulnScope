package com.example.VulnScope.discovery.repository;

import java.util.*;
import org.springframework.data.jpa.repository.JpaRepository;
import com.example.VulnScope.discovery.entity.DiscoveryAsset;

public interface DiscoveryAssetRepository extends JpaRepository<DiscoveryAsset, UUID> {
    List<DiscoveryAsset> findByTargetIdOrderByDiscoveredAtDesc(UUID targetId);
    long countByTargetId(UUID targetId);
    Optional<DiscoveryAsset> findByTargetIdAndNormalizedUrl(UUID targetId, String normalizedUrl);
}
