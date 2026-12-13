package com.example.VulnScope.identity.repository;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import com.example.VulnScope.identity.entity.AuditEvent;

public interface AuditEventRepository extends JpaRepository<AuditEvent, UUID> { }
