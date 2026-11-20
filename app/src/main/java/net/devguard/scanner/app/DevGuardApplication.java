package net.devguard.scanner.app;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * DevGuard Module D - Container Security and Vulnerability Scanning.
 *
 * Pyramid layers assembled here:
 * <ul>
 *   <li>infra: domain model and DTOs,</li>
 *   <li>dal-api: persistence and outbound capability contracts,</li>
 *   <li>dal-jpa: relational adapter, dal-trivy: scanner adapters (Trivy /
 *       stub), dal-messaging: optional Kafka adapter,</li>
 *   <li>service-api / service-impl: published facade and business rules,</li>
 *   <li>ws-rest: inbound REST transport.</li>
 * </ul>
 * Concrete adapters meet only in this assembly module.
 */
@SpringBootApplication
@ComponentScan(basePackages = "net.devguard.scanner")
@EntityScan(basePackages = "net.devguard.scanner.dal.jpa")
@EnableJpaRepositories(basePackages = "net.devguard.scanner.dal.jpa")
public class DevGuardApplication {

    public static void main(String[] args) {
        SpringApplication.run(DevGuardApplication.class, args);
    }
}
