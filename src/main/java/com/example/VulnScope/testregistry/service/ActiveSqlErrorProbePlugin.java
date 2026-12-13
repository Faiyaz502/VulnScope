package com.example.VulnScope.testregistry.service;

import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.springframework.stereotype.Component;

@Component
public class ActiveSqlErrorProbePlugin implements SecurityTestPlugin {
    private static final List<String> MARKERS=List.of("sql syntax", "mysql", "postgresql", "syntax error in string", "odbc sql", "ora-", "sqlite error", "jdbc");
    public String testId(){return "active.sql-error-probe";}
    public int version(){return 1;}
    public String requiredScanProfile(){return "controlled-active";}
    public SecurityTestExecutionResult execute(SecurityTestExecutionContext context) throws Exception {
        URI original=URI.create(context.targetUrl());
        String raw=original.getRawQuery();
        if(raw==null||raw.isBlank()) return new SecurityTestExecutionResult("PASS","No query parameters were present for the bounded SQL error probe.");
        String[] pairs=raw.split("&",-1); int checked=0;
        for(int i=0;i<pairs.length&&checked<3;i++) {
            String[] part=pairs[i].split("=",2); if(part.length==0||part[0].isBlank()) continue;
            String[] mutated=pairs.clone(); mutated[i]=part[0]+"="+(part.length==1?"%27":part[1]+"%27");
            URI probe=new URI(original.getScheme(),original.getRawAuthority(),original.getRawPath(),String.join("&",mutated),original.getRawFragment());
            HttpResponse<byte[]> response=PassiveCookieSecurityPlugin.client().send(PassiveCookieSecurityPlugin.request(probe.toString(),Map.of()),HttpResponse.BodyHandlers.ofByteArray());
            String body=new String(response.body(),0,Math.min(response.body().length,262144),StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            for(String marker:MARKERS) if(body.contains(marker)) return new SecurityTestExecutionResult("OBSERVATION","Parameter '"+part[0]+"' exposed a database error signature ('"+marker+"') after a bounded quote probe; status="+response.statusCode());
            checked++;
        }
        return new SecurityTestExecutionResult("PASS","Checked "+checked+" existing query parameter(s); no database error signature was observed.");
    }
}
