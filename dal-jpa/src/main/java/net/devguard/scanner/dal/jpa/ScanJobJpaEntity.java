package net.devguard.scanner.dal.jpa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * JPA entity backing the {@code scan_jobs} table.
 */
@Entity
@Table(name = "scan_jobs")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class ScanJobJpaEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false, length = 100)
    private String projectId;

    @Column(name = "image_name", nullable = false, length = 255)
    private String imageName;

    @Column(name = "image_tag", length = 100)
    private String imageTag;

    @Column(nullable = false, length = 20)
    private String status;

    @Column(nullable = false)
    private int attempts;

    @Column(name = "max_retries")
    private Integer maxRetries;

    @Column(name = "error_message", length = 2000)
    private String errorMessage;

    @Column(name = "image_source", length = 20)
    private String imageSource;

    @Column(name = "archive_path", length = 1000)
    private String archivePath;

    @Column(name = "external_run_id")
    private Long externalRunId;

    @Column(name = "external_attempt")
    private Integer externalAttempt;

    @Column(name = "external_image_id")
    private Long externalImageId;

    @Column(name = "artifact_digest", length = 128)
    private String artifactDigest;

    @Column(name = "artifact_file_name", length = 255)
    private String artifactFileName;

    @Column(name = "scanner_version", length = 100)
    private String scannerVersion;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "started_at")
    private LocalDateTime startedAt;

    @Column(name = "completed_at")
    private LocalDateTime completedAt;

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
        updatedAt = LocalDateTime.now();
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
