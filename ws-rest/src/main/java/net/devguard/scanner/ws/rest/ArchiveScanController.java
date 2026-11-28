package net.devguard.scanner.ws.rest;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.service.api.ScanModule;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.Map;

/**
 * Upload endpoint for compiled images delivered as archives.
 *
 * <pre>
 * POST /api/scans/archive   (multipart/form-data)
 *   file        required  the image archive: `docker save app:1.0 -o app.tar` (.tar or .tar.gz)
 *   imageName   optional  display name, defaults to the file name
 *   imageTag    optional  display tag, defaults to latest
 *   projectId   optional  defaults to "default"
 *   maxRetries  optional  defaults to 1
 * -> 201 ScanJob (status PENDING, imageSource ARCHIVE)
 * </pre>
 */
@RestController
@RequestMapping("/scans/archive")
@RequiredArgsConstructor
@Slf4j
@Tag(name = "Scan API", description = "Container security and vulnerability scanning (Module D)")
public class ArchiveScanController {

    private final ScanModule scanModule;

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(summary = "Upload a docker save image archive (.tar / .tar.gz) and scan it")
    public ResponseEntity<ScanJob> upload(@RequestPart("file") MultipartFile file,
                                          @RequestParam(required = false) String imageName,
                                          @RequestParam(required = false) String imageTag,
                                          @RequestParam(required = false) String projectId,
                                          @RequestParam(required = false) Integer maxRetries) throws IOException {
        if (file.isEmpty()) {
            throw new IllegalArgumentException("The uploaded archive is empty");
        }
        log.info("REST: archive upload {} ({} bytes)", file.getOriginalFilename(), file.getSize());
        ScanJob job = scanModule.submitArchiveScan(file.getOriginalFilename(), file.getInputStream(),
                imageName, imageTag, projectId, maxRetries);
        return ResponseEntity.status(HttpStatus.CREATED).body(job);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> badRequest(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
    }
}
