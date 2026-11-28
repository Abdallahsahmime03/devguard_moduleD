package net.devguard.scanner.dal.jpa;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * Spring Data JPA repository for {@link ScanJobJpaEntity}.
 */
@Repository
public interface ScanJobJpaRepositorySpring extends JpaRepository<ScanJobJpaEntity, Long> {

    List<ScanJobJpaEntity> findByProjectIdOrderByCreatedAtDesc(String projectId);

    List<ScanJobJpaEntity> findByStatusOrderByCreatedAtDesc(String status);

    Optional<ScanJobJpaEntity> findFirstByExternalRunIdAndExternalAttempt(Long externalRunId, Integer externalAttempt);
}
