package com.example.VulnScope.target;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import java.time.Instant;
import com.fasterxml.jackson.databind.*;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.*;
import com.example.VulnScope.scan.repository.ScanJobRepository;
import com.example.VulnScope.target.repository.TargetRepository;
import com.example.VulnScope.target.repository.TargetScopeRepository;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class TargetIntegrationTest {
    @Autowired MockMvc mockMvc;
    @Autowired ObjectMapper objectMapper;
    @Autowired TargetRepository targets;
    @Autowired TargetScopeRepository scopes;
    @Autowired ScanJobRepository scanJobs;

    @BeforeEach void clean() { scanJobs.deleteAll(); scopes.deleteAll(); targets.deleteAll(); }

    @Test
    void targetStartsPendingAndRequiresExplicitHostnameConfirmation() throws Exception {
        Session session = register("target-owner@example.com", "Target Owner");
        String expires = Instant.now().plusSeconds(86400).toString();
        MvcResult result = mockMvc.perform(post("/api/v1/targets").contentType(MediaType.APPLICATION_JSON)
                .content("{\"baseUrl\":\"https://203.0.113.10/app\",\"authorizationExpiresAt\":\"" + expires + "\",\"allowedPaths\":[\"/\",\"/api\"],\"excludedPaths\":[\"/admin\"]}")
                .cookie(session.session(), session.csrf().cookie()).header("X-XSRF-TOKEN", session.csrf().token()))
            .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("PENDING_VERIFICATION"))
            .andExpect(jsonPath("$.scopes.length()").value(3)).andReturn();
        String id = objectMapper.readTree(result.getResponse().getContentAsString()).get("id").asText();
        Csrf verifyCsrf = csrf();
        mockMvc.perform(post("/api/v1/targets/" + id + "/verify").contentType(MediaType.APPLICATION_JSON)
                .content("{\"confirmation\":\"203.0.113.10\"}").cookie(session.session(), verifyCsrf.cookie()).header("X-XSRF-TOKEN", verifyCsrf.token()))
            .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("VERIFIED"));
    }

    @Test
    void privateAndMalformedTargetsAreRejected() throws Exception {
        Session session = register("target-safe@example.com", "Target Safe");
        String body = "{\"baseUrl\":\"http://127.0.0.1:8080\",\"authorizationExpiresAt\":\"" + Instant.now().plusSeconds(86400) + "\"}";
        mockMvc.perform(post("/api/v1/targets").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(session.session(), session.csrf().cookie()).header("X-XSRF-TOKEN", session.csrf().token()))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.errorCode").value("INVALID_TARGET_URL"));
    }

    @Test
    void invalidScopeAndWrongVerificationAreRejected() throws Exception {
        Session session = register("target-validation@example.com", "Target Validation");
        String body = "{\"baseUrl\":\"https://203.0.113.12\",\"authorizationExpiresAt\":\"" + Instant.now().plusSeconds(86400) + "\",\"allowedPaths\":[\"api\"]}";
        mockMvc.perform(post("/api/v1/targets").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(session.session(), session.csrf().cookie()).header("X-XSRF-TOKEN", session.csrf().token()))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.errorCode").value("INVALID_SCOPE_PATH"));
    }

    @Test
    void wrongHostnameConfirmationAndCrossTenantVerificationAreDenied() throws Exception {
        Session owner = register("owner-verify@example.com", "Owner Verify");
        String body = "{\"baseUrl\":\"https://203.0.113.13\",\"authorizationExpiresAt\":\"" + Instant.now().plusSeconds(86400) + "\"}";
        MvcResult created = mockMvc.perform(post("/api/v1/targets").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(owner.session(), owner.csrf().cookie()).header("X-XSRF-TOKEN", owner.csrf().token())).andExpect(status().isOk()).andReturn();
        String id = objectMapper.readTree(created.getResponse().getContentAsString()).get("id").asText();
        Session other = register("other-verify@example.com", "Other Verify");
        mockMvc.perform(post("/api/v1/targets/" + id + "/verify").contentType(MediaType.APPLICATION_JSON).content("{\"confirmation\":\"wrong.example\"}")
                .cookie(owner.session(), other.csrf().cookie()).header("X-XSRF-TOKEN", other.csrf().token()))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.errorCode").value("AUTHORIZATION_CONFIRMATION_FAILED"));
        mockMvc.perform(post("/api/v1/targets/" + id + "/verify").contentType(MediaType.APPLICATION_JSON).content("{\"confirmation\":\"203.0.113.13\"}")
                .cookie(other.session(), other.csrf().cookie()).header("X-XSRF-TOKEN", other.csrf().token()))
            .andExpect(status().isForbidden());
    }

    @Test
    void targetListIsTenantScoped() throws Exception {
        Session first = register("first-target@example.com", "First Target");
        Session second = register("second-target@example.com", "Second Target");
        String body = "{\"baseUrl\":\"https://203.0.113.11\",\"authorizationExpiresAt\":\"" + Instant.now().plusSeconds(86400) + "\"}";
        mockMvc.perform(post("/api/v1/targets").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(first.session(), first.csrf().cookie()).header("X-XSRF-TOKEN", first.csrf().token())).andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/targets").cookie(second.session())).andExpect(status().isOk()).andExpect(content().json("[]"));
    }

    @Test
    void targetDetailIsTenantScoped() throws Exception {
        Session owner = register("detail-owner@example.com", "Detail Owner");
        String body = "{\"baseUrl\":\"https://203.0.113.14\",\"authorizationExpiresAt\":\"" + Instant.now().plusSeconds(86400) + "\"}";
        MvcResult created = mockMvc.perform(post("/api/v1/targets").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(owner.session(), owner.csrf().cookie()).header("X-XSRF-TOKEN", owner.csrf().token())).andExpect(status().isOk()).andReturn();
        String id = objectMapper.readTree(created.getResponse().getContentAsString()).get("id").asText();
        mockMvc.perform(get("/api/v1/targets/" + id).cookie(owner.session()))
            .andExpect(status().isOk()).andExpect(jsonPath("$.hostname").value("203.0.113.14"));

        Session other = register("detail-other@example.com", "Detail Other");
        mockMvc.perform(get("/api/v1/targets/" + id).cookie(other.session()))
            .andExpect(status().isForbidden()).andExpect(jsonPath("$.errorCode").value("TARGET_ACCESS_DENIED"));
    }

    @Test
    void targetCanBeDisabledWithoutDeletingItsScope() throws Exception {
        Session owner = register("disable-owner@example.com", "Disable Owner");
        String body = "{\"baseUrl\":\"https://203.0.113.15\",\"authorizationExpiresAt\":\"" + Instant.now().plusSeconds(86400) + "\",\"allowedPaths\":[\"/api\"]}";
        MvcResult created = mockMvc.perform(post("/api/v1/targets").contentType(MediaType.APPLICATION_JSON).content(body)
                .cookie(owner.session(), owner.csrf().cookie()).header("X-XSRF-TOKEN", owner.csrf().token())).andExpect(status().isOk()).andReturn();
        String id = objectMapper.readTree(created.getResponse().getContentAsString()).get("id").asText();
        Csrf csrf = csrf();
        mockMvc.perform(post("/api/v1/targets/" + id + "/disable")
                .cookie(owner.session(), csrf.cookie()).header("X-XSRF-TOKEN", csrf.token()))
            .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("DISABLED"))
            .andExpect(jsonPath("$.scopes.length()").value(1));
    }

    private Session register(String email, String name) throws Exception {
        Csrf token = csrf();
        MvcResult result = mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + email + "\",\"password\":\"strong-password-123\",\"displayName\":\"" + name + "\"}")
                .cookie(token.cookie()).header("X-XSRF-TOKEN", token.token())).andExpect(status().isOk()).andReturn();
        return new Session(result.getResponse().getCookie("vulnscope_session"), csrf());
    }
    private Csrf csrf() throws Exception { MvcResult result = mockMvc.perform(get("/api/v1/auth/csrf")).andExpect(status().isOk()).andReturn(); MockHttpServletResponse response = result.getResponse(); return new Csrf(objectMapper.readTree(response.getContentAsString()).get("token").asText(), response.getCookie("XSRF-TOKEN")); }
    private record Csrf(String token, Cookie cookie) { }
    private record Session(Cookie session, Csrf csrf) { }
}
