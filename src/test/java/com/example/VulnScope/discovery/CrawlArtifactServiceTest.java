package com.example.VulnScope.discovery;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import java.io.IOException;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.mock.web.MockMultipartFile;
import com.example.VulnScope.discovery.entity.CrawlArtifact;
import com.example.VulnScope.discovery.repository.CrawlArtifactRepository;
import com.example.VulnScope.discovery.service.CrawlService;
import com.example.VulnScope.discovery.service.impl.CrawlArtifactServiceImpl;
import com.example.VulnScope.identity.*;
import com.example.VulnScope.web.ApiException;

class CrawlArtifactServiceTest {
    private CrawlArtifactRepository artifacts;
    private CrawlService crawls;
    private CrawlArtifactServiceImpl service;
    private AuthenticatedUser user;
    private UUID runId;

    @BeforeEach void setUp() {
        artifacts = mock(CrawlArtifactRepository.class);
        crawls = mock(CrawlService.class);
        service = new CrawlArtifactServiceImpl(artifacts, crawls);
        user = new AuthenticatedUser(UUID.randomUUID(), UUID.randomUUID(), Role.OWNER);
        runId = UUID.randomUUID();
        when(artifacts.save(any(CrawlArtifact.class))).thenAnswer(i -> i.getArgument(0));
    }

    @Test void savesAndListsSupportedArtifact() {
        var file = new MockMultipartFile("file", "shot.png", "image/png", new byte[]{1, 2});
        assertEquals("SCREENSHOT", service.save(user, runId, "SCREENSHOT", file).getArtifactType());
        when(artifacts.findByCrawlRunIdOrderByCreatedAtDesc(runId)).thenReturn(List.of());
        assertTrue(service.list(user, runId).isEmpty());
        verify(crawls, times(2)).get(user, runId);
    }

    @Test void appliesSafeFileDefaults() throws IOException {
        var file = new MockMultipartFile("file", null, null, new byte[]{1});
        var artifact = service.save(user, runId, "BROWSER_TRACE", file);
        assertEquals("", artifact.getFilename());
        assertEquals("application/octet-stream", artifact.getContentType());
        var missingMetadata = mock(org.springframework.web.multipart.MultipartFile.class);
        when(missingMetadata.getSize()).thenReturn(1L);
        when(missingMetadata.getOriginalFilename()).thenReturn(null);
        when(missingMetadata.getContentType()).thenReturn(null);
        when(missingMetadata.getBytes()).thenReturn(new byte[]{2});
        var fallback = service.save(user, runId, "SCREENSHOT", missingMetadata);
        assertEquals("artifact", fallback.getFilename());
        assertEquals("application/octet-stream", fallback.getContentType());
    }

    @Test void rejectsInvalidAndOversizedFiles() {
        var small = new MockMultipartFile("file", "x", "text/plain", new byte[]{1});
        assertThrows(ApiException.class, () -> service.save(user, runId, "VIDEO", small));
        assertThrows(ApiException.class, () -> service.save(user, runId, "SCREENSHOT", null));
        var large = mock(org.springframework.web.multipart.MultipartFile.class);
        when(large.getSize()).thenReturn(10_000_001L);
        assertThrows(ApiException.class, () -> service.save(user, runId, "SCREENSHOT", large));
    }

    @Test void convertsReadFailureToApiError() throws IOException {
        var file = mock(org.springframework.web.multipart.MultipartFile.class);
        when(file.getSize()).thenReturn(1L);
        when(file.getOriginalFilename()).thenReturn("x");
        when(file.getContentType()).thenReturn("text/plain");
        when(file.getBytes()).thenThrow(new IOException("read failed"));
        assertThrows(ApiException.class, () -> service.save(user, runId, "SCREENSHOT", file));
    }
}
