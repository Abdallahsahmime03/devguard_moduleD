package net.devguard.scanner.dal.api;

import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;

import java.util.List;
import java.util.Optional;

/**
 * Repository contract for {@link ScanJob} executions.
 *
 * The DAL-API layer defines WHAT data operations are available,
 * not HOW they are implemented (JPA, MongoDB, ...).
 */
public interface ScanJobRepository {

    ScanJob save(ScanJob job);

    Optional<ScanJob> findById(Long id);

    List<ScanJob> findAll();

    List<ScanJob> findByProjectId(String projectId);

    List<ScanJob> findByStatus(ScanStatus status);

    void deleteById(Long id);

    boolean existsById(Long id);

    long count();
}
