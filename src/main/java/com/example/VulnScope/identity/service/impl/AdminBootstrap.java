package com.example.VulnScope.identity.service.impl;

import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import com.example.VulnScope.identity.Role;
import com.example.VulnScope.identity.entity.AuditEvent;
import com.example.VulnScope.identity.entity.Organization;
import com.example.VulnScope.identity.entity.OrganizationMembership;
import com.example.VulnScope.identity.entity.UserAccount;
import com.example.VulnScope.identity.repository.AuditEventRepository;
import com.example.VulnScope.identity.repository.MembershipRepository;
import com.example.VulnScope.identity.repository.OrganizationRepository;
import com.example.VulnScope.identity.repository.UserAccountRepository;

@Component
public class AdminBootstrap {
    private final UserAccountRepository users;
    private final OrganizationRepository organizations;
    private final MembershipRepository memberships;
    private final AuditEventRepository auditEvents;
    private final PasswordEncoder passwordEncoder;
    private final String email;
    private final String password;

    public AdminBootstrap(UserAccountRepository users, OrganizationRepository organizations, MembershipRepository memberships,
                          AuditEventRepository auditEvents, PasswordEncoder passwordEncoder,
                          @Value("${vulnscope.admin.email:}") String email,
                          @Value("${vulnscope.admin.password:}") String password) {
        this.users = users; this.organizations = organizations; this.memberships = memberships; this.auditEvents = auditEvents;
        this.passwordEncoder = passwordEncoder; this.email = email; this.password = password;
    }

    @EventListener(ApplicationReadyEvent.class)
    @Transactional
    public void createConfiguredAdmin() {
        if (email.isBlank() || password.isBlank() || users.existsByEmail(email.trim().toLowerCase())) return;
        UserAccount user = users.save(new UserAccount(UUID.randomUUID(), email.trim().toLowerCase(), passwordEncoder.encode(password), "VulnScope Administrator"));
        Organization organization = organizations.save(new Organization(UUID.randomUUID(), "VulnScope Administration"));
        memberships.save(new OrganizationMembership(UUID.randomUUID(), organization.getId(), user.getId(), Role.ADMIN));
        auditEvents.save(new AuditEvent(organization.getId(), user.getId(), "ADMIN_BOOTSTRAPPED", null, null));
    }
}
