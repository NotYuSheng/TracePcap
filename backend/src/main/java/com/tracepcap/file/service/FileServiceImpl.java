package com.tracepcap.file.service;

import com.tracepcap.common.exception.DuplicateFileException;
import com.tracepcap.common.exception.InvalidFileException;
import com.tracepcap.common.exception.PacketCountExceededException;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.file.dto.FileMetadataDto;
import com.tracepcap.file.dto.FileUploadResponse;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.entity.FileEntity.FileSource;
import com.tracepcap.file.event.FileDeletedEvent;
import com.tracepcap.file.event.FileUploadedEvent;
import com.tracepcap.file.mapper.FileMapper;
import com.tracepcap.file.repository.FileRepository;
import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;

/** Implementation of FileService */
@Slf4j
@Service
public class FileServiceImpl implements FileService {

  private final FileRepository fileRepository;
  private final StorageService storageService;
  private final FileMapper fileMapper;
  private final ApplicationEventPublisher eventPublisher;

  private static final List<String> ALLOWED_EXTENSIONS = Arrays.asList(".pcap", ".pcapng", ".cap");

  /**
   * The largest capture we will accept, from {@code app.max-file-size} (#779).
   *
   * <p>Was a hardcoded 500 MB, which is how a 468 MB capture was accepted and then failed with an
   * OutOfMemoryError 25 minutes into parsing. The value the entrypoint derives from the memory
   * budget, and that {@code /system/limits} reports to the upload page, was never consulted here —
   * so the number the user was shown and the number actually enforced were different numbers.
   */
  private final long maxFileSize;

  /**
   * The most packets we will accept in a single capture, from {@code app.max-packets} (env {@code
   * MAX_UPLOAD_PACKETS}). A provisioning contract rather than a hard technical ceiling: packet
   * count is the dominant driver of database row counts, and therefore of the parallel-query shared
   * memory Postgres needs in {@code /dev/shm}. Raising it means also raising the Postgres {@code
   * shm_size}/{@code work_mem} budget in the compose files — see {@code .env.example}. A
   * non-positive value disables the check. Enforced against the {@code capinfos} count, which is an
   * upper bound on rows actually inserted, so the gate never lets through more than it advertises.
   */
  private final long maxPackets;

  /**
   * Size-gated fail-closed threshold for the packet gate, from {@code
   * app.max-packets-verify-fraction} (default 0.5), as a fraction of {@link #maxFileSize}.
   *
   * <p>When {@code capinfos} can't produce a count (timeout, non-zero exit, parse failure) the gate
   * has nothing to compare against. Failing open unconditionally would be weakest exactly where it
   * matters most: a very large capture is both the one the gate should stop and the one most likely
   * to make capinfos slow or trip its timeout. So the gate fails <em>open</em> for a small file
   * (which cannot hold a dangerous packet count) and fails <em>closed</em> for a file at or above
   * this fraction of the size cap, where an unverifiable count is genuinely suspicious. A file over
   * {@code maxFileSize} is already rejected by {@code validateFile}, so this only bites in the band
   * below that cap. Set to {@code >= 1.0} to restore pure fail-open behaviour.
   */
  private final double maxPacketsVerifyFraction;

  /**
   * The only transaction an upload or merge opens: around the metadata insert and the {@link
   * FileUploadedEvent} publish (#826).
   *
   * <p>{@code uploadFile} and {@code mergeFiles} used to be {@code @Transactional}, and {@code
   * JpaTransactionManager} takes a pooled connection the moment the transaction begins. That held a
   * connection through the hashing, the {@code capinfos} count (up to 15s), the MinIO upload and,
   * for a merge, the source downloads and a {@code mergecap} run of up to five minutes. A handful
   * of concurrent large uploads could drain the pool and stall every other request. None of that
   * work needs the database. The duplicate-hash lookup runs on its own, and the insert and publish
   * need a transaction only because {@code FileUploadEventListener} is an {@code AFTER_COMMIT}
   * listener. Without a commit, analysis would never start.
   *
   * <p>A TransactionTemplate rather than a self-injected proxy, as in {@code AdjudicatorRunner}:
   * the boundary is visible at the call site.
   */
  private final TransactionTemplate persistTx;
  /** Who is uploading, for "delete your own captures"; absent in unit tests. */
  private com.tracepcap.config.security.CurrentActor currentActor;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setCurrentActor(com.tracepcap.config.security.CurrentActor currentActor) {
    this.currentActor = currentActor;
  }

  private String uploader() {
    return currentActor == null ? null : currentActor.username();
  }

  public FileServiceImpl(
      FileRepository fileRepository,
      StorageService storageService,
      FileMapper fileMapper,
      ApplicationEventPublisher eventPublisher,
      PlatformTransactionManager txManager,
      @Value("${app.max-file-size:536870912}") long maxFileSize,
      @Value("${app.max-packets:2000000}") long maxPackets,
      @Value("${app.max-packets-verify-fraction:0.5}") double maxPacketsVerifyFraction) {
    this.fileRepository = fileRepository;
    this.storageService = storageService;
    this.fileMapper = fileMapper;
    this.eventPublisher = eventPublisher;
    this.persistTx = new TransactionTemplate(txManager);
    this.maxFileSize = maxFileSize;
    this.maxPackets = maxPackets;
    this.maxPacketsVerifyFraction = maxPacketsVerifyFraction;
  }

  /**
   * Inserts the file row and publishes {@link FileUploadedEvent} inside one short transaction, so
   * the {@code AFTER_COMMIT} listener starts analysis only once the row is visible. This is the
   * only place an upload or merge holds a DB connection (see {@link #persistTx}).
   */
  /**
   * {@link #persistAndPublish}, turning a lost duplicate race into the usual 409.
   *
   * <p>The hash check before the upload is only a fast path. Two identical uploads can both pass it
   * before either inserts (8 simultaneous ones all did), so the unique index
   * {@code uq_files_file_hash} (V44) is what actually enforces one capture per hash. The loser's
   * insert fails here. Its MinIO object is now orphaned, so remove it, then answer exactly as the
   * fast path would have, with the winner's id.
   */
  private FileEntity persistOrReportDuplicate(FileEntity fileEntity, String storedPath) {
    try {
      return persistAndPublish(fileEntity);
    } catch (org.springframework.dao.DataIntegrityViolationException e) {
      Optional<FileEntity> winner =
          fileEntity.getFileHash() == null
              ? Optional.empty()
              : fileRepository.findFirstByFileHashAndIsVersionFalseOrderByUploadedAtDesc(fileEntity.getFileHash());
      if (winner.isEmpty()) throw e; // some other constraint; not a duplicate
      try {
        storageService.deleteFile(storedPath);
      } catch (Exception cleanup) {
        log.warn("Could not remove orphaned upload {} after duplicate race: {}", storedPath, cleanup.getMessage());
      }
      log.info("Duplicate upload lost the race to {}; rejected", winner.get().getId());
      throw new DuplicateFileException(winner.get().getId());
    }
  }

  /**
   * Re-analyses a capture with other options, as a new version (#915 phase 3). The version gets its
   * own copy of the capture in storage, so deleting either never breaks the other, and its own
   * analysis; the original is left as it was. A version of a version derives from the original.
   * The duplicate-upload check doesn't apply (versions share the original's hash).
   */
  @Override
  public FileUploadResponse reanalyse(
      UUID fileId, boolean enableNdpi, boolean enableSuricata, boolean enableFileExtraction) {
    FileEntity source =
        fileRepository.findById(fileId).orElseThrow(() -> new ResourceNotFoundException("File not found: " + fileId));
    if (source.getStatus() == FileEntity.FileStatus.PROCESSING || source.getStatus() == FileEntity.FileStatus.UPLOADING) {
      throw new IllegalArgumentException("Wait for the current analysis to finish before re-analysing.");
    }
    if (source.getPacketsPrunedAt() != null) {
      throw new IllegalArgumentException(
          "Retention already deleted this capture's packets, so it can't be re-analysed.");
    }
    UUID rootId = source.getDerivedFrom() != null && source.isVersion() ? source.getDerivedFrom() : source.getId();
    UUID versionId = UUID.randomUUID();
    String objectName = versionId + getFileExtension(source.getFileName());
    storageService.copyFile(source.getMinioPath(), objectName);
    FileEntity version =
        FileEntity.builder()
            .id(versionId)
            .fileName(source.getFileName())
            .fileSize(source.getFileSize())
            .packetCount(source.getPacketCount())
            .minioPath(objectName)
            .uploadedAt(LocalDateTime.now())
            .uploadedBy(uploader())
            .status(FileEntity.FileStatus.PROCESSING)
            .fileHash(source.getFileHash())
            .source(source.getSource())
            .enableNdpi(true) // always runs (ADR 0001); the argument is ignored
            .enableSuricata(enableSuricata)
            .enableFileExtraction(enableFileExtraction)
            .derivedFrom(rootId)
            .isVersion(true)
            .build();
    try {
      FileEntity saved =
          persistTx.execute(
              status -> {
                FileEntity s = fileRepository.save(version);
                // Before the analysis trigger: listeners copy what belongs to the capture.
                eventPublisher.publishEvent(new com.tracepcap.file.event.FileVersionCreatedEvent(this, versionId, source.getId()));
                eventPublisher.publishEvent(new FileUploadedEvent(this, versionId));
                return s;
              });
      log.info("Re-analysing {} as version {}", fileId, versionId);
      return fileMapper.toUploadResponse(saved);
    } catch (RuntimeException e) {
      storageService.deleteFile(objectName); // don't leave the copy behind
      throw e;
    }
  }

  @Override
  public java.util.List<FileMetadataDto> versions(UUID fileId) {
    FileEntity f =
        fileRepository.findById(fileId).orElseThrow(() -> new ResourceNotFoundException("File not found: " + fileId));
    UUID rootId = f.isVersion() && f.getDerivedFrom() != null ? f.getDerivedFrom() : f.getId();
    java.util.List<FileMetadataDto> out = new java.util.ArrayList<>();
    fileRepository.findById(rootId).ifPresent(r -> out.add(fileMapper.toMetadataDto(r)));
    fileRepository.findByDerivedFromOrderByUploadedAtAsc(rootId).forEach(v -> out.add(fileMapper.toMetadataDto(v)));
    if (out.stream().noneMatch(d -> d.getFileId().equals(fileId.toString()))) {
      out.add(fileMapper.toMetadataDto(f)); // a version whose original was deleted
    }
    return out;
  }

  private FileEntity persistAndPublish(FileEntity fileEntity) {
    return persistTx.execute(
        status -> {
          FileEntity saved = fileRepository.save(fileEntity);
          eventPublisher.publishEvent(new FileUploadedEvent(this, saved.getId()));
          return saved;
        });
  }

  /**
   * Enforces the packet provisioning limit for one capture, before any storage/analysis work.
   *
   * <p>Three cases: (1) a known count over {@link #maxPackets} → reject with the count and limit;
   * (2) an unknown count ({@code null}) on a file at/above {@link #maxPacketsVerifyFraction} of the
   * size cap → reject as unverifiable (see that field's javadoc for the rationale); (3) otherwise
   * allow. Disabled entirely when {@code maxPackets <= 0}.
   *
   * @param packetCount the capinfos count, or {@code null} if it could not be determined
   * @param fileSizeBytes the capture's size, used only for the size-gated fail-closed decision
   * @param label capture name for the rejection log line
   * @param retryable whether an unverifiable-count rejection should tell the operator to retry —
   *     {@code true} for a direct upload (a transient capinfos failure may clear), {@code false}
   *     for a merge (the merged file is deterministic, so capinfos fails identically on retry)
   */
  // Package-private for direct unit testing of the gate branches (see FileServiceImplTest, #827).
  void enforcePacketLimit(Long packetCount, long fileSizeBytes, String label, boolean retryable) {
    if (maxPackets <= 0) {
      return;
    }
    if (packetCount != null) {
      if (packetCount > maxPackets) {
        log.warn(
            "Upload rejected: {} has {} packets, over the provisioned limit of {}",
            label,
            packetCount,
            maxPackets);
        throw new PacketCountExceededException(packetCount, maxPackets);
      }
      return;
    }
    // Unknown count: fail closed only for large files, where an unverifiable size is suspicious.
    // A fraction >= 1.0 means "never fail closed" (pure fail-open); handle it explicitly rather
    // than
    // via the threshold, since validateFile admits a file exactly at maxFileSize (its check is
    // strictly greater-than) and that would otherwise still trip a threshold of maxFileSize.
    if (maxPacketsVerifyFraction >= 1.0) {
      return;
    }
    long verifyThreshold = (long) (maxFileSize * maxPacketsVerifyFraction);
    if (fileSizeBytes >= verifyThreshold) {
      log.warn(
          "Upload rejected: could not verify packet count for {} ({} bytes >= {} threshold); "
              + "too large to accept unverified against the {}-packet limit",
          label,
          fileSizeBytes,
          verifyThreshold,
          maxPackets);
      throw new PacketCountExceededException(maxPackets, retryable);
    }
  }

  // Deliberately NOT @Transactional — see persistTx (#826).
  @Override
  public FileUploadResponse uploadFile(
      MultipartFile file,
      boolean enableNdpi,
      boolean enableSuricata,
      boolean enableFileExtraction,
      FileSource source,
      boolean generateStory,
      boolean keepForever) {
    log.info("Starting file upload: {}", file.getOriginalFilename());

    // Validate file
    validateFile(file);

    // Strip any Windows/Unix path prefix from the original filename (legacy IE sends full path)
    String originalFilename = stripPath(file.getOriginalFilename());

    // Compute SHA-256 hash to detect duplicates
    String fileHash = computeSha256(file);

    // Reject if a file with the same hash already exists
    Optional<FileEntity> existing =
        fileRepository.findFirstByFileHashAndIsVersionFalseOrderByUploadedAtDesc(fileHash);
    if (existing.isPresent()) {
      throw new DuplicateFileException(existing.get().getId());
    }

    // Count packets up front (best-effort) so the loading view can show a packet-based time
    // estimate immediately, before analysis has run. Overwritten with the exact count on
    // completion.
    // Done before the MinIO upload so an over-limit capture is rejected without first storing it.
    Long packetCount = countPackets(file);

    // Provisioning gate: reject captures larger than this instance is sized for, before spending
    // any
    // upload/analysis work on them (see enforcePacketLimit — including the size-gated fail-closed
    // behaviour when capinfos couldn't produce a count).
    enforcePacketLimit(packetCount, file.getSize(), originalFilename, /* retryable= */ true);

    // Generate unique ID and file name
    UUID fileId = UUID.randomUUID();
    String fileName = fileId.toString() + getFileExtension(originalFilename);
    log.info("DEBUG: Generated fileId: {}, fileName: {}", fileId, fileName);

    try {
      // Upload to MinIO
      String minioPath = storageService.uploadFile(file, fileName);
      log.info("DEBUG: Returned minioPath: {}", minioPath);

      // Save metadata to database
      FileEntity fileEntity =
          FileEntity.builder()
              .id(fileId)
              .fileName(originalFilename)
              .fileSize(file.getSize())
              .packetCount(toStoredPacketCount(packetCount))
              .minioPath(minioPath)
              .uploadedAt(LocalDateTime.now())
            .uploadedBy(uploader())
              .status(FileEntity.FileStatus.PROCESSING)
              .fileHash(fileHash)
              .source(source != null ? source : FileSource.ANALYSIS)
              .enableNdpi(true) // always runs (ADR 0001); the argument is ignored
              .enableSuricata(enableSuricata)
              .enableFileExtraction(enableFileExtraction)
              // Set with the row, so even a very quick analysis finds it when it completes.
              .generateStory(generateStory)
              .storyStatus(generateStory ? FileEntity.STORY_QUEUED : null)
              .keepForever(keepForever)
              .build();

      FileEntity saved = persistOrReportDuplicate(fileEntity, minioPath);
      log.info("File uploaded successfully: {} (ID: {})", originalFilename, fileId);

      return fileMapper.toUploadResponse(saved);

    } catch (DuplicateFileException e) {
      throw e;
    } catch (Exception e) {
      log.error("Failed to upload file: {}", originalFilename, e);
      throw new InvalidFileException("Failed to upload file: " + e.getMessage(), e);
    }
  }

  @Override
  @Transactional(readOnly = true)
  public FileMetadataDto getFileMetadata(UUID fileId) {
    FileEntity fileEntity =
        fileRepository
            .findById(fileId)
            .orElseThrow(() -> new ResourceNotFoundException("File", "id", fileId));

    return fileMapper.toMetadataDto(fileEntity);
  }

  @Override
  @Transactional(readOnly = true)
  public Page<FileMetadataDto> getAllFiles(Pageable pageable, FileSource source) {
    if (source != null) {
      return fileRepository.findBySource(source, pageable).map(fileMapper::toMetadataDto);
    }
    return fileRepository.findAll(pageable).map(fileMapper::toMetadataDto);
  }

  @Override
  @Transactional(readOnly = true)
  public Page<FileMetadataDto> getAllFiles(
      Pageable pageable, com.tracepcap.file.repository.FileListFilter filter) {
    return fileRepository.findAll(filter.toSpecification(), pageable).map(fileMapper::toMetadataDto);
  }

  /** The furthest a capture can be kept by date; past that, keep it forever instead. */
  static final java.time.Duration MAX_EXTENSION = java.time.Duration.ofDays(366);

  @Override
  @Transactional
  public FileMetadataDto setExpiry(UUID fileId, boolean keepForever, java.time.LocalDateTime expiresAt) {
    FileEntity file =
        fileRepository
            .findById(fileId)
            .orElseThrow(() -> new ResourceNotFoundException("File", "id", fileId));
    if (keepForever) {
      file.setKeepForever(true);
      file.setExpiresAt(null);
    } else {
      java.time.LocalDateTime now = java.time.LocalDateTime.now();
      if (expiresAt != null && !expiresAt.isAfter(now)) {
        throw new IllegalArgumentException("expiresAt must be in the future");
      }
      if (expiresAt != null && expiresAt.isAfter(now.plus(MAX_EXTENSION))) {
        throw new IllegalArgumentException("expiresAt can be at most a year away; keep it forever instead");
      }
      file.setKeepForever(false);
      file.setExpiresAt(expiresAt);
    }
    log.info("Capture {} expiry: keepForever={}, expiresAt={}", fileId, file.isKeepForever(), file.getExpiresAt());
    return fileMapper.toMetadataDto(fileRepository.save(file));
  }

  @Override
  @Transactional(readOnly = true)
  public InputStream downloadFile(UUID fileId) {
    FileEntity fileEntity =
        fileRepository
            .findById(fileId)
            .orElseThrow(() -> new ResourceNotFoundException("File", "id", fileId));

    return storageService.downloadFile(fileEntity.getMinioPath());
  }

  @Override
  @Transactional
  public void deleteFile(UUID fileId) {
    FileEntity fileEntity =
        fileRepository
            .findById(fileId)
            .orElseThrow(() -> new ResourceNotFoundException("File", "id", fileId));
    // Extraction runs after the analysis completes (#1372); deleting under it would leave its
    // carved files in storage with nothing pointing at them.
    if (FileEntity.EXTRACTION_RUNNING.equals(fileEntity.getExtractionStatus())) {
      throw new com.tracepcap.common.exception.ConflictException(
          "Files are still being extracted from this capture. Delete it once extraction finishes.");
    }

    // Delete from MinIO
    storageService.deleteFile(fileEntity.getMinioPath());

    // Delete from database
    fileRepository.delete(fileEntity);

    // The FK cascade empties the packet partition but cannot remove the partition itself, so it
    // must be dropped explicitly or every deleted file leaves an empty table attached to `packets`
    // (#394). Announced rather than called directly: dropping it means reaching into `analysis`,
    // and `file` must not depend on `analysis` (LayerDependencyTest forbids the cycle).
    eventPublisher.publishEvent(new FileDeletedEvent(this, fileId));

    log.info("File deleted successfully: {} (ID: {})", fileEntity.getFileName(), fileId);
  }

  @Override
  @Transactional(readOnly = true)
  public String getFileName(UUID fileId) {
    FileEntity fileEntity =
        fileRepository
            .findById(fileId)
            .orElseThrow(() -> new ResourceNotFoundException("File", "id", fileId));

    return fileEntity.getFileName();
  }

  @Override
  public FileEntity getFileById(UUID fileId) {
    return fileRepository
        .findById(fileId)
        .orElseThrow(() -> new ResourceNotFoundException("File", "id", fileId));
  }

  /** Validate uploaded file */
  private void validateFile(MultipartFile file) {
    // Check if file is empty
    if (file.isEmpty()) {
      throw new InvalidFileException("File is empty");
    }

    // Check file size
    if (file.getSize() > maxFileSize) {
      throw new InvalidFileException(
          "File size exceeds maximum allowed size of " + (maxFileSize / 1024 / 1024) + "MB");
    }

    // Check file extension (strip any Windows/Unix path prefix before checking)
    String originalFilename = stripPath(file.getOriginalFilename());
    if (originalFilename == null
        || originalFilename.isBlank()
        || !hasValidExtension(originalFilename)) {
      throw new InvalidFileException(
          "Invalid file type. Only .pcap, .pcapng, and .cap files are supported");
    }
  }

  /** Check if file has valid extension */
  private boolean hasValidExtension(String filename) {
    String extension = getFileExtension(filename).toLowerCase();
    return ALLOWED_EXTENSIONS.contains(extension);
  }

  /** Get file extension from filename */
  private String getFileExtension(String filename) {
    int lastDotIndex = filename.lastIndexOf('.');
    return lastDotIndex > 0 ? filename.substring(lastDotIndex) : "";
  }

  /**
   * Strip any Windows or Unix directory prefix from a filename so that only the bare name is
   * stored. Legacy browsers (IE11) send the full client-side path (e.g. C:\Users\…\file.pcap) in
   * the Content-Disposition header; modern browsers send just the filename.
   */
  private String stripPath(String originalFilename) {
    if (originalFilename == null) return null;
    int lastSep = Math.max(originalFilename.lastIndexOf('/'), originalFilename.lastIndexOf('\\'));
    return lastSep >= 0 ? originalFilename.substring(lastSep + 1) : originalFilename;
  }

  @Override
  // Deliberately NOT @Transactional — see persistTx (#826).
  public FileUploadResponse mergeFiles(
      List<UUID> fileIds,
      String mergedFileName,
      boolean enableNdpi,
      boolean enableSuricata,
      boolean enableFileExtraction) {
    if (fileIds == null || fileIds.size() < 2) {
      throw new InvalidFileException("At least two files are required for merging");
    }

    log.info("Starting PCAP merge for {} files: {}", fileIds.size(), fileIds);

    List<File> tempInputs = new ArrayList<>();
    File tempOutput = null;

    try {
      // Download each source file to a local temp file
      for (UUID fileId : fileIds) {
        FileEntity entity = getFileById(fileId);
        File tmp = File.createTempFile("merge-input-" + fileId, ".pcap");
        storageService.downloadFileToLocal(entity.getMinioPath(), tmp);
        tempInputs.add(tmp);
      }

      // Build mergecap command
      tempOutput = File.createTempFile("merge-output-", ".pcap");
      List<String> cmd = new ArrayList<>();
      cmd.add("mergecap");
      cmd.add("-w");
      cmd.add(tempOutput.getAbsolutePath());
      for (File f : tempInputs) {
        cmd.add(f.getAbsolutePath());
      }

      log.info("Running mergecap: {}", cmd);
      Process process = new ProcessBuilder(cmd).redirectErrorStream(true).start();

      // Drain stdout/stderr in a background thread to prevent blocking
      final StringBuilder processOutput = new StringBuilder();
      Thread drainThread =
          new Thread(
              () -> {
                try {
                  processOutput.append(new String(process.getInputStream().readAllBytes()));
                } catch (IOException ignored) {
                }
              });
      drainThread.setDaemon(true);
      drainThread.start();

      boolean finished = process.waitFor(5, TimeUnit.MINUTES);
      drainThread.join(5000);
      if (!finished) {
        process.destroyForcibly();
        throw new InvalidFileException("mergecap timed out after 5 minutes");
      }
      int exitCode = process.exitValue();
      if (exitCode != 0) {
        throw new InvalidFileException("mergecap failed (exit " + exitCode + "): " + processOutput);
      }

      // A merge is the other path onto the same analysis pipeline as an upload, and mergecap's
      // output is unbounded — it is at least the sum of its inputs, each already validated
      // individually but never checked together. Without this, two files just under maxFileSize
      // merge into one well over it, sail past the only gate that exists (validateFile, which
      // mergeFiles never calls), and hit analyzeFile exactly the way the original #779 capture
      // did. Checked here, before the hash/upload/persist work below, rather than after.
      if (tempOutput.length() > maxFileSize) {
        throw new InvalidFileException(
            "Merged file size ("
                + (tempOutput.length() / 1024 / 1024)
                + "MB) exceeds maximum allowed size of "
                + (maxFileSize / 1024 / 1024)
                + "MB");
      }

      // Compute hash by streaming the merged file (avoids loading it fully into memory)
      String fileHash = computeSha256FromFile(tempOutput);

      Optional<FileEntity> existing =
          fileRepository.findFirstByFileHashAndIsVersionFalseOrderByUploadedAtDesc(fileHash);
      if (existing.isPresent()) {
        throw new DuplicateFileException(existing.get().getId());
      }

      // Use caller-supplied name or auto-generate from source names
      String mergedName =
          (mergedFileName != null && !mergedFileName.isBlank())
              ? sanitizeMergedFileName(mergedFileName)
              : buildAutoMergedName(fileIds);

      // Same provisioning gate as a direct upload — a merge is the other path onto the analysis
      // pipeline, so two under-limit captures must not merge into one over-limit capture and slip
      // past it. Checked here, before the upload/persist work below.
      Long mergedPacketCount = countPackets(tempOutput);
      // retryable=false: the merged file is deterministic, so a capinfos failure will recur on
      // retry.
      enforcePacketLimit(
          mergedPacketCount, tempOutput.length(), mergedName, /* retryable= */ false);

      // Stream-upload the merged file to MinIO (avoids loading it fully into memory)
      UUID newFileId = UUID.randomUUID();
      String storedName = newFileId + ".pcap";
      storageService.uploadFile(tempOutput, storedName, "application/vnd.tcpdump.pcap");

      // Persist metadata
      FileEntity fileEntity =
          FileEntity.builder()
              .id(newFileId)
              .fileName(mergedName)
              .fileSize(tempOutput.length())
              .packetCount(toStoredPacketCount(mergedPacketCount))
              .minioPath(storedName)
              .uploadedAt(LocalDateTime.now())
            .uploadedBy(uploader())
              .status(FileEntity.FileStatus.PROCESSING)
              .fileHash(fileHash)
              .enableNdpi(true) // always runs (ADR 0001); the argument is ignored
              .enableSuricata(enableSuricata)
              .enableFileExtraction(enableFileExtraction)
              .build();

      FileEntity saved = persistOrReportDuplicate(fileEntity, storedName);
      log.info("Merged PCAP saved: {} (ID: {})", mergedName, newFileId);

      return fileMapper.toUploadResponse(saved);

    } catch (InvalidFileException | DuplicateFileException | PacketCountExceededException e) {
      throw e;
    } catch (Exception e) {
      log.error("Failed to merge PCAP files", e);
      throw new InvalidFileException("Failed to merge files: " + e.getMessage(), e);
    } finally {
      for (File f : tempInputs) {
        try {
          Files.deleteIfExists(f.toPath());
        } catch (IOException ignored) {
        }
      }
      if (tempOutput != null) {
        try {
          Files.deleteIfExists(tempOutput.toPath());
        } catch (IOException ignored) {
        }
      }
    }
  }

  private String buildAutoMergedName(List<UUID> fileIds) {
    final int MAX_PART = 20;
    final int MAX_SHOWN = 3;
    List<String> parts = new ArrayList<>();
    for (int i = 0; i < Math.min(MAX_SHOWN, fileIds.size()); i++) {
      try {
        String base = getFileById(fileIds.get(i)).getFileName().replaceFirst("\\.[^.]+$", "");
        parts.add(base.length() > MAX_PART ? base.substring(0, MAX_PART) : base);
      } catch (Exception ignored) {
        parts.add(fileIds.get(i).toString().substring(0, 8));
      }
    }
    String joined = String.join("+", parts);
    if (fileIds.size() > MAX_SHOWN) {
      joined += "+" + (fileIds.size() - MAX_SHOWN) + "_more";
    }
    return "merged_" + joined + ".pcap";
  }

  private String sanitizeMergedFileName(String name) {
    // Strip any path separators and control characters, ensure .pcap extension
    String safe = name.replaceAll("[/\\\\<>:\"|?*\\p{Cntrl}]", "_").trim();
    if (safe.isBlank()) {
      safe = "merged";
    }
    // Ensure it ends with .pcap
    if (!safe.toLowerCase().endsWith(".pcap")) {
      safe = safe + ".pcap";
    }
    return safe;
  }

  private String computeSha256FromFile(File file) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      try (InputStream is =
          new DigestInputStream(new BufferedInputStream(new FileInputStream(file)), digest)) {
        byte[] buf = new byte[8192];
        while (is.read(buf) != -1) {
          /* drain to feed the digest */
        }
      }
      return HexFormat.of().formatHex(digest.digest());
    } catch (Exception e) {
      throw new InvalidFileException("Could not compute hash of merged file", e);
    }
  }

  // capinfos machine-readable output line: "Number of packets:   21364"
  private static final Pattern PACKET_COUNT_PATTERN =
      Pattern.compile("Number of packets:\\s*(\\d+)");

  /**
   * Narrows the {@code Long} capinfos count to the entity's {@code Integer} column for the loading
   * view's estimate. Null-safe; clamps a count above {@link Integer#MAX_VALUE} rather than letting
   * it wrap to a negative number (the stored value is a best-effort estimate, not the enforced
   * gate).
   */
  private static Integer toStoredPacketCount(Long packetCount) {
    if (packetCount == null) {
      return null;
    }
    return (int) Math.min(packetCount, Integer.MAX_VALUE);
  }

  // Short bound for the best-effort packet count: capinfos -c only scans record headers and is fast
  // even on large files, and this runs on the request thread inside the upload/merge transaction,
  // so
  // it must never hold resources long. On timeout we give up and fall back to the size-based
  // estimate.
  private static final int CAPINFOS_TIMEOUT_SECONDS = 15;

  /**
   * Counts packets in an uploaded capture by streaming it through {@code capinfos -M -c -} (reads
   * stdin, ~ms even for large files). Used to compute a packet-count-based analysis time estimate
   * up front — cost tracks packets, not bytes. Best-effort: any failure returns {@code null} and
   * the estimate falls back to a size-based one. Never throws.
   *
   * <p>Returns a {@code Long}: the provisioning gate compares against {@code app.max-packets} (a
   * long) which an operator may raise above {@link Integer#MAX_VALUE}, so the count must not
   * silently overflow at parse time — a capture past 2^31-1 packets would otherwise throw and
   * fail-open.
   */
  private Long countPackets(MultipartFile file) {
    Process process = null;
    try {
      process = new ProcessBuilder("capinfos", "-M", "-c", "-").redirectErrorStream(false).start();
      final Process p = process;
      // Drain stdout on a daemon thread so waitFor's timeout is honoured even if capinfos hangs
      // without closing stdout (a blocking readAllBytes here would bypass the timeout entirely).
      StringBuilder output = new StringBuilder();
      Thread reader = drainStdout(p, output);
      // Feed the capture into capinfos stdin on a daemon thread so we can read stdout concurrently
      // (avoids a pipe-buffer deadlock). A broken pipe (capinfos closing stdin early) is expected.
      Thread feeder =
          new Thread(
              () -> {
                try (InputStream in = file.getInputStream();
                    OutputStream out = p.getOutputStream()) {
                  in.transferTo(out);
                } catch (IOException ignored) {
                  // capinfos may close stdin before consuming everything — not an error for -c
                }
              });
      feeder.setDaemon(true);
      feeder.start();

      if (!process.waitFor(CAPINFOS_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
        process.destroyForcibly();
        return null;
      }
      feeder.join(2000);
      reader.join(2000);
      if (process.exitValue() != 0) return null;
      Matcher m = PACKET_COUNT_PATTERN.matcher(output.toString());
      return m.find() ? Long.parseLong(m.group(1)) : null;
    } catch (Exception e) {
      log.warn(
          "capinfos packet count failed for {}: {}", file.getOriginalFilename(), e.getMessage());
      if (process != null) process.destroyForcibly();
      return null;
    }
  }

  /** Packet count for a local capture file via {@code capinfos -M -c <path>}. Best-effort. */
  private Long countPackets(File file) {
    Process process = null;
    try {
      process =
          new ProcessBuilder("capinfos", "-M", "-c", file.getAbsolutePath())
              .redirectErrorStream(false)
              .start();
      // Drain stdout on a daemon thread so a hung capinfos can't block past waitFor's timeout.
      StringBuilder output = new StringBuilder();
      Thread reader = drainStdout(process, output);
      if (!process.waitFor(CAPINFOS_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
        process.destroyForcibly();
        return null;
      }
      reader.join(2000);
      if (process.exitValue() != 0) return null;
      Matcher m = PACKET_COUNT_PATTERN.matcher(output.toString());
      return m.find() ? Long.parseLong(m.group(1)) : null;
    } catch (Exception e) {
      log.warn("capinfos packet count failed for {}: {}", file.getName(), e.getMessage());
      if (process != null) process.destroyForcibly();
      return null;
    }
  }

  /** Reads a process's stdout into {@code sink} on a started daemon thread (UTF-8). */
  private Thread drainStdout(Process process, StringBuilder sink) {
    Thread reader =
        new Thread(
            () -> {
              try (InputStream in = process.getInputStream()) {
                sink.append(new String(in.readAllBytes(), StandardCharsets.UTF_8));
              } catch (IOException ignored) {
                // best-effort: caller treats missing output as an unparseable count → null
              }
            });
    reader.setDaemon(true);
    reader.start();
    return reader;
  }

  /** Compute SHA-256 hex digest of the uploaded file using a streaming approach */
  private String computeSha256(MultipartFile file) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      try (InputStream is = file.getInputStream()) {
        byte[] buffer = new byte[8192];
        int bytesRead;
        while ((bytesRead = is.read(buffer)) != -1) {
          digest.update(buffer, 0, bytesRead);
        }
      }
      return HexFormat.of().formatHex(digest.digest());
    } catch (Exception e) {
      log.error(
          "Failed to compute SHA-256 for file {}: {}", file.getOriginalFilename(), e.getMessage());
      throw new InvalidFileException("Could not process file: failed to compute hash", e);
    }
  }
}
