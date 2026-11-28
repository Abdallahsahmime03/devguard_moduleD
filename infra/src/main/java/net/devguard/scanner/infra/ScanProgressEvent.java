package net.devguard.scanner.infra;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Progress event sent back to Module A on {@code devguard.scan.progress}:
 * one event per real state change of a scan run attempt.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ScanProgressEvent {

    /** Status labels agreed with Module A. */
    public static final String WAITING = "EN ATTENTE";
    public static final String RUNNING = "EN COURS";
    public static final String COMPLETED = "TERMINÉE";
    public static final String FAILED = "ÉCHOUÉE";

    private Long scanRunId;
    private Integer attempt;

    /** {@link #WAITING}, {@link #RUNNING}, {@link #COMPLETED} or {@link #FAILED}. */
    private String status;

    /** Short information, or the technical error when the attempt failed. */
    private String message;

    /** This module's result id (e.g. {@code scan-007}) when completed; null otherwise. */
    private String scannerResultId;

    /** UTC time of the event, ISO-8601. */
    private String reportedAt;
}
