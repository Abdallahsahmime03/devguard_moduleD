package net.devguard.scanner.dal.jpa;

import lombok.RequiredArgsConstructor;
import net.devguard.scanner.dal.api.ScanJobRepository;
import net.devguard.scanner.infra.ImageSource;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * JPA implementation of {@link ScanJobRepository}: bridges the DAL-API
 * contract with JPA entities and converts between both representations.
 */
@Repository
@RequiredArgsConstructor
public class ScanJobRepositoryJpaImpl implements ScanJobRepository {

    private final ScanJobJpaRepositorySpring jpaRepository;

    @Override
    public ScanJob save(ScanJob job) {
        return toDomainEntity(jpaRepository.save(toJpaEntity(job)));
    }

    @Override
    public Optional<ScanJob> findById(Long id) {
        return jpaRepository.findById(id).map(this::toDomainEntity);
    }

    @Override
    public List<ScanJob> findAll() {
        return jpaRepository.findAll().stream().map(this::toDomainEntity).toList();
    }

    @Override
    public List<ScanJob> findByProjectId(String projectId) {
        return jpaRepository.findByProjectIdOrderByCreatedAtDesc(projectId).stream()
                .map(this::toDomainEntity)
                .toList();
    }

    @Override
    public List<ScanJob> findByStatus(ScanStatus status) {
        return jpaRepository.findByStatusOrderByCreatedAtDesc(status.name()).stream()
                .map(this::toDomainEntity)
                .toList();
    }

    @Override
    public void deleteById(Long id) {
        jpaRepository.deleteById(id);
    }

    @Override
    public boolean existsById(Long id) {
        return jpaRepository.existsById(id);
    }

    @Override
    public long count() {
        return jpaRepository.count();
    }

    @Override
    public Optional<ScanJob> findByExternalRun(Long externalRunId, Integer externalAttempt) {
        return jpaRepository.findFirstByExternalRunIdAndExternalAttempt(externalRunId, externalAttempt)
                .map(this::toDomainEntity);
    }

    private ScanJobJpaEntity toJpaEntity(ScanJob domain) {
        ScanJobJpaEntity jpa = new ScanJobJpaEntity();
        jpa.setId(domain.getId());
        jpa.setProjectId(domain.getProjectId());
        jpa.setImageName(domain.getImageName());
        jpa.setImageTag(domain.getImageTag());
        jpa.setStatus(domain.getStatus() != null ? domain.getStatus().name() : null);
        jpa.setAttempts(domain.getAttempts());
        jpa.setMaxRetries(domain.getMaxRetries());
        jpa.setErrorMessage(domain.getErrorMessage());
        jpa.setScannerVersion(domain.getScannerVersion());
        jpa.setImageSource(domain.getImageSource() != null ? domain.getImageSource().name() : null);
        jpa.setArchivePath(domain.getArchivePath());
        jpa.setExternalRunId(domain.getExternalRunId());
        jpa.setExternalAttempt(domain.getExternalAttempt());
        jpa.setExternalImageId(domain.getExternalImageId());
        jpa.setArtifactDigest(domain.getArtifactDigest());
        jpa.setArtifactFileName(domain.getArtifactFileName());
        jpa.setCreatedAt(domain.getCreatedAt());
        jpa.setStartedAt(domain.getStartedAt());
        jpa.setCompletedAt(domain.getCompletedAt());
        jpa.setUpdatedAt(domain.getUpdatedAt());
        return jpa;
    }

    private ScanJob toDomainEntity(ScanJobJpaEntity jpa) {
        return ScanJob.builder()
                .id(jpa.getId())
                .projectId(jpa.getProjectId())
                .imageName(jpa.getImageName())
                .imageTag(jpa.getImageTag())
                .status(jpa.getStatus() != null ? ScanStatus.valueOf(jpa.getStatus()) : null)
                .attempts(jpa.getAttempts())
                .maxRetries(jpa.getMaxRetries())
                .errorMessage(jpa.getErrorMessage())
                .scannerVersion(jpa.getScannerVersion())
                .imageSource(jpa.getImageSource() != null ? ImageSource.valueOf(jpa.getImageSource()) : ImageSource.AUTO)
                .archivePath(jpa.getArchivePath())
                .externalRunId(jpa.getExternalRunId())
                .externalAttempt(jpa.getExternalAttempt())
                .externalImageId(jpa.getExternalImageId())
                .artifactDigest(jpa.getArtifactDigest())
                .artifactFileName(jpa.getArtifactFileName())
                .createdAt(jpa.getCreatedAt())
                .startedAt(jpa.getStartedAt())
                .completedAt(jpa.getCompletedAt())
                .updatedAt(jpa.getUpdatedAt())
                .build();
    }
}
