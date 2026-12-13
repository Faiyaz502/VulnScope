package com.example.VulnScope.finding.service;
import java.util.UUID;
import com.example.VulnScope.discovery.service.CrawlFetcher;
import com.example.VulnScope.identity.AuthenticatedUser;
public interface CrawlFindingAnalyzer { void analyze(AuthenticatedUser principal, UUID targetId, UUID crawlRunId, String url, CrawlFetcher.FetchedPage page); }
