package com.example.VulnScope.discovery.repository;
import java.util.*;
import org.springframework.data.jpa.repository.JpaRepository;
import com.example.VulnScope.discovery.entity.CrawlPage;
public interface CrawlPageRepository extends JpaRepository<CrawlPage, UUID> { List<CrawlPage> findByCrawlRunIdOrderByDiscoveredAtAsc(UUID crawlRunId); }
