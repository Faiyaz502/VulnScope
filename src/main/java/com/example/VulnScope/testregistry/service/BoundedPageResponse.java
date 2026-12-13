package com.example.VulnScope.testregistry.service;

import java.io.InputStream;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

record BoundedPageResponse(int status, String contentType, String body, boolean truncated) {
    static final int MAX_BODY_BYTES = 512 * 1024;

    static BoundedPageResponse get(String targetUrl) throws Exception {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3))
            .followRedirects(HttpClient.Redirect.NEVER).build();
        HttpRequest request = HttpRequest.newBuilder(URI.create(targetUrl)).timeout(Duration.ofSeconds(5))
            .header("Accept", "text/html, text/plain, application/json;q=0.8, */*;q=0.1").GET().build();
        HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream body = response.body()) {
            byte[] bytes = body.readNBytes(MAX_BODY_BYTES + 1);
            return new BoundedPageResponse(response.statusCode(), response.headers().firstValue("content-type").orElse(""),
                new String(bytes, 0, Math.min(bytes.length, MAX_BODY_BYTES), StandardCharsets.UTF_8), bytes.length > MAX_BODY_BYTES);
        }
    }
}
