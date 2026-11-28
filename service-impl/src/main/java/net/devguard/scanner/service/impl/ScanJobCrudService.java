package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import net.devguard.scanner.dal.api.ScanJobRepository;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

/**
 * CRUD service and exclusive owner of {@link ScanJobRepository}
 * (Pyramid Architecture, sections 3.3 and 8.2): every other component reaches
 * scan jobs through this class, never through the repository. It holds no
 * business logic, so it stays the single interception and audit surface for
 * the scan job lifecycle.
 */
@Service
@RequiredArgsConstructor
public class ScanJobCrudService {

    private final ScanJobRepository repository;

    public ScanJob save(ScanJob job) {
        return repository.save(job);
    }

    public Optional<ScanJob> findById(Long id) {
        return repository.findById(id);
    }

    public List<ScanJob> findAll() {
        return repository.findAll();
    }

    public List<ScanJob> findByProjectId(String projectId) {
        return repository.findByProjectId(projectId);
    }

    public List<ScanJob> findByStatus(ScanStatus status) {
        return repository.findByStatus(status);
    }

    public Optional<ScanJob> findByExternalRun(Long externalRunId, Integer externalAttempt) {
        return repository.findByExternalRun(externalRunId, externalAttempt);
    }

    public boolean existsById(Long id) {
        return repository.existsById(id);
    }

    public long count() {
        return repository.count();
    }
}
