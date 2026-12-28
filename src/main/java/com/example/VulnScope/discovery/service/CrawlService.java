package com.example.VulnScope.discovery.service;
import java.util.*;
import com.example.VulnScope.discovery.DiscoveryDtos;
import com.example.VulnScope.identity.AuthenticatedUser;
public interface CrawlService { DiscoveryDtos.CrawlResponse start(AuthenticatedUser principal, UUID targetId, DiscoveryDtos.CrawlRequest request); DiscoveryDtos.CrawlResponse get(AuthenticatedUser principal, UUID runId); List<DiscoveryDtos.CrawlPageResponse> pages(AuthenticatedUser principal, UUID runId); }
