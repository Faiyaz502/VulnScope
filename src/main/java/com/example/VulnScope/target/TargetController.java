package com.example.VulnScope.target;

import java.util.*;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import com.example.VulnScope.identity.AuthenticatedUser;

@RestController
@RequestMapping("/api/v1/targets")
public class TargetController {
    private final TargetService targetService;
    public TargetController(TargetService targetService) { this.targetService=targetService; }
    @GetMapping public List<TargetDtos.Response> list(@AuthenticationPrincipal AuthenticatedUser principal) { return targetService.list(principal); }
    @PostMapping public TargetDtos.Response create(@AuthenticationPrincipal AuthenticatedUser principal, @Valid @RequestBody TargetDtos.CreateRequest request) { return targetService.create(principal, request); }
    @PostMapping("/{id}/verify") public TargetDtos.Response verify(@AuthenticationPrincipal AuthenticatedUser principal, @PathVariable UUID id, @Valid @RequestBody TargetDtos.VerifyRequest request) { return targetService.verify(principal, id, request); }
}
