package com.example.VulnScope.web;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Function;
import org.springframework.http.HttpStatus;

public final class CursorPagination {
    private CursorPagination() { }
    public static <T> CursorPage<T> page(List<T> ordered, String cursor, int requestedLimit, Function<T, String> key) {
        int limit = Math.max(1, Math.min(requestedLimit, 100));
        int start = 0;
        if (cursor != null && !cursor.isBlank()) {
            final String decoded;
            try {
                decoded = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ex) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_CURSOR", "The cursor is invalid.");
            }
            int found = -1;
            for (int i = 0; i < ordered.size(); i++) if (key.apply(ordered.get(i)).equals(decoded)) { found = i; break; }
            if (found < 0) throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_CURSOR", "The cursor is invalid.");
            start = found + 1;
        }
        int end = Math.min(start + limit, ordered.size());
        List<T> items = ordered.subList(start, end);
        boolean hasMore = end < ordered.size();
        String next = hasMore && !items.isEmpty() ? Base64.getUrlEncoder().withoutPadding().encodeToString(key.apply(items.get(items.size() - 1)).getBytes(StandardCharsets.UTF_8)) : null;
        return new CursorPage<>(items, next, hasMore);
    }
}
