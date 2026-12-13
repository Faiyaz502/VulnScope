package com.example.VulnScope.discovery.service;
import java.net.URI;
public interface CrawlFetcher { FetchedPage fetch(URI uri); record FetchedPage(int statusCode, String contentType, String body) { } }
