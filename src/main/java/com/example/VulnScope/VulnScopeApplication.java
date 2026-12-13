package com.example.VulnScope;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class VulnScopeApplication {

	public static void main(String[] args) {
		SpringApplication.run(VulnScopeApplication.class, args);
        
	}

}
