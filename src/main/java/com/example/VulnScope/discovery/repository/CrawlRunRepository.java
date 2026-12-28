package com.example.VulnScope.discovery.repository;
import java.util.*;
import org.springframework.data.jpa.repository.JpaRepository;
import com.example.VulnScope.discovery.entity.CrawlRun;
public interface CrawlRunRepository extends JpaRepository<CrawlRun, UUID> { List<CrawlRun> findByOrganizationIdOrderByCreatedAtDesc(UUID organizationId); }
