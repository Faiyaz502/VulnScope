package com.example.VulnScope.web;

import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import org.junit.jupiter.api.Test;

class CursorPaginationTest {
    @Test
    void malformedAndUnknownCursorsAreClientErrors() {
        assertEquals("INVALID_CURSOR", assertThrows(ApiException.class,
            () -> CursorPagination.page(List.of("one"), "%%%", 10, value -> value)).getErrorCode());
        assertEquals("INVALID_CURSOR", assertThrows(ApiException.class,
            () -> CursorPagination.page(List.of("one"), "dHdv", 10, value -> value)).getErrorCode());
    }

    @Test
    void pageProducesCursorForTheLastReturnedItem() {
        CursorPage<String> page = CursorPagination.page(List.of("one", "two", "three"), null, 2, value -> value);
        assertEquals(List.of("one", "two"), page.items());
        assertTrue(page.hasMore());
        assertNotNull(page.nextCursor());
    }
}
