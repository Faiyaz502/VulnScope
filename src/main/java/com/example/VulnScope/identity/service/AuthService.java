package com.example.VulnScope.identity.service;

import java.util.List;
import com.example.VulnScope.identity.AuthDtos;
import com.example.VulnScope.identity.AuthenticatedUser;
import com.example.VulnScope.identity.entity.*;

public interface AuthService {
    SessionResult register(AuthDtos.RegisterRequest request, String ipAddress);
    SessionResult login(AuthDtos.LoginRequest request, String ipAddress);
    void logout(String rawToken);
    void requestPasswordReset(AuthDtos.PasswordResetRequest request, String ipAddress);
    void confirmPasswordReset(AuthDtos.PasswordResetConfirmRequest request);
    AuthDtos.MfaEnrollmentResponse beginMfa(AuthenticatedUser principal);
    void verifyMfa(AuthenticatedUser principal, AuthDtos.MfaCodeRequest request);
    SessionLookup lookup(String rawToken);
    SessionLookup lookupFromPrincipal(AuthenticatedUser principal);
    List<AuthDtos.OrganizationResponse> organizationsFor(AuthenticatedUser principal);
    AuthDtos.OrganizationResponse organizationFor(AuthenticatedUser principal, java.util.UUID organizationId);
    record SessionResult(String token, AuthDtos.SessionResponse response) { }
    record SessionLookup(AuthSession session, UserAccount user, OrganizationMembership membership) { }
}
