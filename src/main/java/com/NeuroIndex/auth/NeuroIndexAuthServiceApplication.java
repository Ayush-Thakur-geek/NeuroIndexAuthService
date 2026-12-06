package com.NeuroIndex.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaAuditing;

@SpringBootApplication
@EnableJpaAuditing
@EntityScan("com.NeuroIndex.entity.models")
public class NeuroIndexAuthServiceApplication {

	public static void main(String[] args) {
		SpringApplication.run(NeuroIndexAuthServiceApplication.class, args);
	}

}
