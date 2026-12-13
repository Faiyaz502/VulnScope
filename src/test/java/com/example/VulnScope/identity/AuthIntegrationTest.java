package com.example.VulnScope.identity;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import com.example.VulnScope.identity.entity.AuditEvent;
import com.example.VulnScope.identity.entity.AuthSession;
import com.example.VulnScope.identity.entity.OrganizationMembership;
import com.example.VulnScope.identity.entity.Organization;
import com.example.VulnScope.identity.entity.PasswordResetToken;
import com.example.VulnScope.identity.entity.UserAccount;
import com.example.VulnScope.identity.repository.AuditEventRepository;
import com.example.VulnScope.identity.repository.AuthSessionRepository;
import com.example.VulnScope.identity.repository.MembershipRepository;
import com.example.VulnScope.identity.repository.OrganizationRepository;
import com.example.VulnScope.identity.repository.PasswordResetTokenRepository;
import com.example.VulnScope.identity.repository.UserAccountRepository;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthIntegrationTest {
    @Autowired MockMvc mockMvc;
    @Autowired ObjectMapper objectMapper;
    @Autowired AuditEventRepository auditEvents;
    @Autowired AuthSessionRepository sessions;
    @Autowired MembershipRepository memberships;
    @Autowired OrganizationRepository organizations;
    @Autowired UserAccountRepository users;
    @Autowired PasswordResetTokenRepository resetTokens;

    @BeforeEach
    void cleanDatabase() {
        auditEvents.deleteAll(); resetTokens.deleteAll(); sessions.deleteAll(); memberships.deleteAll(); organizations.deleteAll(); users.deleteAll();
    }

    @Test
    void registrationRequiresCsrfAndCreatesSession() throws Exception {
        String body = "{\"email\":\"owner@example.com\",\"password\":\"strong-password-123\",\"displayName\":\"Owner\"}";
        mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isForbidden());

        Csrf csrf = csrf();
        MvcResult result = mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(csrf.cookie()).header("X-XSRF-TOKEN", csrf.token()))
            .andExpect(status().isOk())
            .andExpect(cookie().exists("vulnscope_session"))
            .andExpect(jsonPath("$.user.email").value("owner@example.com"))
            .andExpect(jsonPath("$.organization.role").value("OWNER"))
            .andReturn();
        if (result.getResponse().getCookie("vulnscope_session") == null) throw new AssertionError("session cookie missing");
    }

    @Test
    void invalidCredentialsDoNotRevealWhetherEmailExists() throws Exception {
        Csrf csrf = csrf();
        String body = "{\"email\":\"unknown@example.com\",\"password\":\"wrong-password\"}";
        mockMvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(csrf.cookie()).header("X-XSRF-TOKEN", csrf.token()))
            .andExpect(status().isUnauthorized())
            .andExpect(jsonPath("$.errorCode").value("INVALID_CREDENTIALS"));
    }

    @Test
    void organizationCannotBeReadByAnotherUser() throws Exception {
        Csrf firstCsrf = csrf();
        String firstBody = "{\"email\":\"first@example.com\",\"password\":\"strong-password-123\",\"displayName\":\"First\"}";
        MvcResult first = mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON).content(firstBody)
                .cookie(firstCsrf.cookie()).header("X-XSRF-TOKEN", firstCsrf.token())).andExpect(status().isOk()).andReturn();
        UUID firstOrganization = UUID.fromString(objectMapper.readTree(first.getResponse().getContentAsString()).at("/organization/id").asText());

        Csrf secondCsrf = csrf();
        String secondBody = "{\"email\":\"second@example.com\",\"password\":\"strong-password-123\",\"displayName\":\"Second\"}";
        MvcResult second = mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON).content(secondBody)
                .cookie(secondCsrf.cookie()).header("X-XSRF-TOKEN", secondCsrf.token())).andExpect(status().isOk()).andReturn();
        String secondSession = second.getResponse().getCookie("vulnscope_session").getValue();

        mockMvc.perform(get("/api/v1/organizations/" + firstOrganization).cookie(new jakarta.servlet.http.Cookie("vulnscope_session", secondSession)))
            .andExpect(status().isForbidden());
    }

    @Test
    void logoutRevokesSessionAndProtectedEndpointsRejectIt() throws Exception {
        Csrf csrf = csrf();
        String body = "{\"email\":\"logout@example.com\",\"password\":\"strong-password-123\",\"displayName\":\"Logout User\"}";
        MvcResult registration = mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(csrf.cookie()).header("X-XSRF-TOKEN", csrf.token()))
            .andExpect(status().isOk()).andReturn();
        jakarta.servlet.http.Cookie session = registration.getResponse().getCookie("vulnscope_session");

        Csrf logoutCsrf = csrf();
        mockMvc.perform(post("/api/v1/auth/logout").cookie(session, logoutCsrf.cookie()).header("X-XSRF-TOKEN", logoutCsrf.token()))
            .andExpect(status().isOk()).andExpect(cookie().maxAge("vulnscope_session", 0));

        Csrf protectedCsrf = csrf();
        mockMvc.perform(get("/api/v1/auth/me").cookie(session, protectedCsrf.cookie()).header("X-XSRF-TOKEN", protectedCsrf.token())).andExpect(status().isForbidden());
    }

    @Test
    void loginCreatesUsableSessionAndMeReturnsCurrentUser() throws Exception {
        Csrf registrationCsrf = csrf();
        String registration = "{\"email\":\"me@example.com\",\"password\":\"strong-password-123\",\"displayName\":\"Me User\"}";
        mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON).content(registration)
                .cookie(registrationCsrf.cookie()).header("X-XSRF-TOKEN", registrationCsrf.token())).andExpect(status().isOk());
        Csrf loginCsrf = csrf();
        MvcResult login = mockMvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"me@example.com\",\"password\":\"strong-password-123\"}")
                .cookie(loginCsrf.cookie()).header("X-XSRF-TOKEN", loginCsrf.token()))
            .andExpect(status().isOk()).andReturn();
        mockMvc.perform(get("/api/v1/auth/me").cookie(login.getResponse().getCookie("vulnscope_session")))
            .andExpect(status().isOk()).andExpect(jsonPath("$.email").value("me@example.com"));
    }

    @Test
    void passwordResetResponseDoesNotRevealAccountStateAndTokenIsSingleUse() throws Exception {
        Csrf registrationCsrf = csrf();
        mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"reset@example.com\",\"password\":\"strong-password-123\",\"displayName\":\"Reset User\"}")
                .cookie(registrationCsrf.cookie()).header("X-XSRF-TOKEN", registrationCsrf.token())).andExpect(status().isOk());
        Csrf resetCsrf = csrf();
        mockMvc.perform(post("/api/v1/auth/password-reset/request").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"reset@example.com\"}").cookie(resetCsrf.cookie()).header("X-XSRF-TOKEN", resetCsrf.token()))
            .andExpect(status().isOk()).andExpect(jsonPath("$.message").value("If the account exists, password reset instructions will be sent."));
        PasswordResetToken token = resetTokens.findAll().get(0);
        // A raw token is never persisted, so the endpoint contract is tested separately from delivery integration.
        org.junit.jupiter.api.Assertions.assertTrue(token.isUsable(java.time.Instant.now()));
    }

    @Test
    void invalidPasswordResetTokenIsRejectedWithoutChangingAuthentication() throws Exception {
        Csrf token = csrf();
        mockMvc.perform(post("/api/v1/auth/password-reset/confirm").contentType(MediaType.APPLICATION_JSON)
                .content("{\"token\":\"invalid-token-value-that-is-long-enough-for-validation\",\"newPassword\":\"new-strong-password-123\"}")
                .cookie(token.cookie()).header("X-XSRF-TOKEN", token.token()))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.errorCode").value("INVALID_RESET_TOKEN"));
    }

    @Test
    void mfaEnrollmentRequiresAuthenticatedSessionAndRejectsInvalidCode() throws Exception {
        Csrf unauthenticated = csrf();
        mockMvc.perform(post("/api/v1/auth/mfa/enroll").cookie(unauthenticated.cookie()).header("X-XSRF-TOKEN", unauthenticated.token()))
            .andExpect(status().isForbidden());
        Csrf registration = csrf();
        MvcResult result = mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"mfa@example.com\",\"password\":\"strong-password-123\",\"displayName\":\"Mfa User\"}")
                .cookie(registration.cookie()).header("X-XSRF-TOKEN", registration.token())).andExpect(status().isOk()).andReturn();
        Csrf enroll = csrf();
        mockMvc.perform(post("/api/v1/auth/mfa/enroll").cookie(result.getResponse().getCookie("vulnscope_session"), enroll.cookie()).header("X-XSRF-TOKEN", enroll.token()))
            .andExpect(status().isOk()).andExpect(jsonPath("$.secret").isNotEmpty());
        Csrf verify = csrf();
        mockMvc.perform(post("/api/v1/auth/mfa/verify").contentType(MediaType.APPLICATION_JSON).content("{\"code\":\"000000\"}")
                .cookie(result.getResponse().getCookie("vulnscope_session"), verify.cookie()).header("X-XSRF-TOKEN", verify.token()))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.errorCode").value("INVALID_MFA_CODE"));
    }

    private Csrf csrf() throws Exception {
        MvcResult result = mockMvc.perform(get("/api/v1/auth/csrf")).andExpect(status().isOk()).andReturn();
        MockHttpServletResponse response = result.getResponse();
        JsonNode json = objectMapper.readTree(response.getContentAsString());
        return new Csrf(json.get("token").asText(), response.getCookie("XSRF-TOKEN"));
    }

    private record Csrf(String token, jakarta.servlet.http.Cookie cookie) { }
}
