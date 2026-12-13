package com.example.VulnScope.target;

import java.time.Instant;
import java.util.*;
import jakarta.validation.constraints.*;
import com.example.VulnScope.target.entity.TargetStatus;

public final class TargetDtos {
    private TargetDtos() { }
    public record CreateRequest(@NotBlank @Size(max=2048) String baseUrl, @NotNull @Future Instant authorizationExpiresAt, @Size(max=2048) List<@NotBlank String> allowedPaths, @Size(max=2048) List<@NotBlank String> excludedPaths) { }
    public record VerifyRequest(@NotBlank String confirmation) { }
    public record ScopeResponse(String type, String value) { }
    public record Response(UUID id, String baseUrl, String hostname, int port, TargetStatus status, Instant authorizationExpiresAt, Instant verifiedAt, List<ScopeResponse> scopes) { }
}
