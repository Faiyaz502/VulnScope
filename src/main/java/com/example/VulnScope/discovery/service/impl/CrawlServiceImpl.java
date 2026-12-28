package com.example.VulnScope.discovery.service.impl;

import java.net.URI;
import java.util.*;
import java.util.regex.*;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import com.example.VulnScope.discovery.*;
import com.example.VulnScope.discovery.entity.*;
import com.example.VulnScope.discovery.repository.*;
import com.example.VulnScope.discovery.service.*;
import com.example.VulnScope.identity.AuthenticatedUser;
import com.example.VulnScope.target.entity.*;
import com.example.VulnScope.target.repository.TargetScopeRepository;
import com.example.VulnScope.target.service.TargetService;
import com.example.VulnScope.web.ApiException;
import com.example.VulnScope.finding.service.CrawlFindingAnalyzer;

@Service
public class CrawlServiceImpl implements CrawlService {
    private static final Pattern HREF = Pattern.compile("(?i)<a[^>]+href\\s*=\\s*[\\\"']([^\\\"'#]+)");
    private final CrawlRunRepository runs; private final CrawlPageRepository pages; private final TargetService targets; private final TargetScopeRepository scopes; private final CrawlFetcher fetcher; private final CrawlFindingAnalyzer analyzer;
    public CrawlServiceImpl(CrawlRunRepository runs, CrawlPageRepository pages, TargetService targets, TargetScopeRepository scopes, CrawlFetcher fetcher, CrawlFindingAnalyzer analyzer) { this.runs=runs; this.pages=pages; this.targets=targets; this.scopes=scopes; this.fetcher=fetcher; this.analyzer=analyzer; }

    @Override @Transactional
    public DiscoveryDtos.CrawlResponse start(AuthenticatedUser principal, UUID targetId, DiscoveryDtos.CrawlRequest request) {
        Target target=targets.requireScannable(principal,targetId); URI seed=normalize(request.seedUrl()); if(!inScope(target,seed,scopes.findByTargetId(targetId))) throw new ApiException(HttpStatus.BAD_REQUEST,"CRAWL_SEED_OUT_OF_SCOPE","The crawl seed is outside the target scope.");
        int max=Math.min(100,Math.max(1,request.maxPages()==null?10:request.maxPages())); CrawlRun run=runs.save(new CrawlRun(UUID.randomUUID(),principal.organizationId(),targetId,seed.toString(),max)); run.start();
        try { crawl(principal,run,target,seed); run.complete(); } catch(RuntimeException e) { run.fail(e.getMessage()); } runs.save(run); return response(run);
    }
    private void crawl(AuthenticatedUser principal, CrawlRun run, Target target, URI seed) {
        Set<String> visited=new LinkedHashSet<>(); Deque<URI> pending=new ArrayDeque<>(); pending.add(seed); Set<String> disallowed=robots(target);
        while(!pending.isEmpty() && visited.size()<run.getMaxPages()) { URI uri=pending.removeFirst(); String normalized=uri.toString(); if(!visited.add(normalized)||!inScope(target,uri,scopes.findByTargetId(target.getId()))||disallowed.stream().anyMatch(uri.getPath()::startsWith)) continue; CrawlFetcher.FetchedPage fetched=fetcher.fetch(uri); pages.save(new CrawlPage(UUID.randomUUID(),run.getId(),normalized,fetched.statusCode(),fetched.contentType(),fetched.body())); analyzer.analyze(principal,target.getId(),run.getId(),normalized,fetched); run.visited(); if(fetched.contentType()!=null&&fetched.contentType().toLowerCase(Locale.ROOT).contains("html")) { Matcher m=HREF.matcher(fetched.body()); while(m.find()&&pending.size()+visited.size()<run.getMaxPages()*3) { try { URI link=normalize(uri.resolve(m.group(1)).toString()); if(inScope(target,link,scopes.findByTargetId(target.getId()))) pending.add(link); } catch(Exception ignored) { } } } }
    }
    private Set<String> robots(Target target) { try { CrawlFetcher.FetchedPage page=fetcher.fetch(URI.create(target.getScheme()+"://"+target.getHostname()+"/robots.txt")); Set<String> result=new HashSet<>(); boolean applies=false; for(String line:page.body().split("\\R")){String s=line.trim(); if(s.regionMatches(true,0,"user-agent:",0,11)) applies=s.substring(11).trim().equals("*"); else if(applies&&s.regionMatches(true,0,"disallow:",0,9)){String path=s.substring(9).trim();if(!path.isBlank())result.add(path);} } return result; } catch(RuntimeException ignored){return Set.of();} }
    @Override @Transactional(readOnly=true) public DiscoveryDtos.CrawlResponse get(AuthenticatedUser principal,UUID id){ CrawlRun run=owned(principal,id); return response(run); }
    @Override @Transactional(readOnly=true) public List<DiscoveryDtos.CrawlPageResponse> pages(AuthenticatedUser principal,UUID id){ owned(principal,id); return pages.findByCrawlRunIdOrderByDiscoveredAtAsc(id).stream().map(p->new DiscoveryDtos.CrawlPageResponse(p.getId(),p.getNormalizedUrl(),p.getStatusCode(),p.getContentType(),p.getBodySha256(),p.getDiscoveredAt())).toList(); }
    private CrawlRun owned(AuthenticatedUser p,UUID id){if(p==null)throw new ApiException(HttpStatus.UNAUTHORIZED,"AUTHENTICATION_REQUIRED","Authentication is required."); CrawlRun r=runs.findById(id).orElseThrow(()->new ApiException(HttpStatus.NOT_FOUND,"CRAWL_NOT_FOUND","Crawl run was not found."));if(!r.getOrganizationId().equals(p.organizationId()))throw new ApiException(HttpStatus.FORBIDDEN,"CRAWL_ACCESS_DENIED","Crawl access is not available.");return r;}
    private static DiscoveryDtos.CrawlResponse response(CrawlRun r){return new DiscoveryDtos.CrawlResponse(r.getId(),r.getTargetId(),r.getSeedUrl(),r.getStatus().name(),r.getMaxPages(),r.getPagesVisited(),r.getCreatedAt(),r.getFinishedAt(),r.getError());}
    private static URI normalize(String raw){try{URI u=URI.create(raw.trim());if(u.getScheme()==null||u.getHost()==null||u.getUserInfo()!=null||u.getQuery()!=null||u.getFragment()!=null||!List.of("http","https").contains(u.getScheme().toLowerCase(Locale.ROOT)))throw new IllegalArgumentException();int p=u.getPort();if((u.getScheme().equalsIgnoreCase("https")&&p==443)||(u.getScheme().equalsIgnoreCase("http")&&p==80))p=-1;return new URI(u.getScheme().toLowerCase(Locale.ROOT),null,u.getHost().toLowerCase(Locale.ROOT),p,u.getPath()==null||u.getPath().isBlank()?"/":u.getPath(),null,null);}catch(Exception e){throw new ApiException(HttpStatus.BAD_REQUEST,"INVALID_CRAWL_URL","The crawl URL is invalid.");}}
    private static boolean inScope(Target t,URI u,List<TargetScope> ss){int port=u.getPort()>0?u.getPort():(u.getScheme().equalsIgnoreCase("https")?443:80);if(!t.getScheme().equalsIgnoreCase(u.getScheme())||!t.getHostname().equalsIgnoreCase(u.getHost())||t.getPort()!=port)return false;String path=u.getPath();List<TargetScope>a=ss.stream().filter(s->s.getScopeType().equals("ALLOW_PATH")).toList();List<TargetScope>x=ss.stream().filter(s->s.getScopeType().equals("EXCLUDE_PATH")).toList();if(!a.isEmpty()&&a.stream().noneMatch(s->path.equals(s.getValue())||path.startsWith(s.getValue().endsWith("/")?s.getValue():s.getValue()+"/")))return false;return x.stream().noneMatch(s->path.equals(s.getValue())||path.startsWith(s.getValue().endsWith("/")?s.getValue():s.getValue()+"/"));}
}
