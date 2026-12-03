package io.tracelens.importer;

import io.minio.GetObjectArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import io.minio.RemoveObjectArgs;
import io.minio.errors.ErrorResponseException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${TL_UPLOAD_ENABLED:false} or ${TL_WORKBENCH_ENABLED:false}")
class Storage implements AutoCloseable {
    static final long MAX_UPLOAD = 2L * 1024 * 1024 * 1024;
    private static final long PART_BYTES = 8L * 1024 * 1024;
    private final MinioClient minio;
    private final String rawBucket;
    private final String batchBucket;
    private final Path temporary;

    Storage(@Value("${TL_S3_ENDPOINT}") String endpoint,
                  @Value("${TL_S3_REGION:us-east-1}") String region,
                  @Value("${TL_S3_ACCESS_KEY}") String access,
                  @Value("${TL_S3_SECRET_KEY}") String secret,
                  @Value("${TL_S3_RAW_BUCKET:tl-raw}") String rawBucket,
                  @Value("${TL_S3_BATCH_BUCKET:tl-batch}") String batchBucket,
                  @Value("${TL_IMPORT_TEMP:${java.io.tmpdir}/tracelens-upload}") Path temporary) throws IOException {
        minio = MinioClient.builder().endpoint(endpoint).region(region).credentials(access, secret).build();
        minio.setTimeout(5000, 15000, 15000);
        if (rawBucket.equals(batchBucket)) throw new IllegalArgumentException("Separate original and batch buckets required");
        this.rawBucket = rawBucket;
        this.batchBucket = batchBucket;
        this.temporary = Files.createDirectories(temporary).toRealPath();
    }

    record Digest(long size, String sha) {}

    record Input(Path path) implements AutoCloseable {
        @Override
        public void close() throws IOException {
            Files.deleteIfExists(path);
            Files.deleteIfExists(path.getParent());
        }
    }

    static String rawKey(UUID id) {
        return id + "/upload";
    }

    static String batchKey(UUID id) {
        return id + "/batch.zip";
    }

    Input incoming(String filename) throws IOException {
        return new Input(Files.createTempDirectory(temporary, "receive-").resolve(filename));
    }

    static Digest copy(InputStream input, OutputStream output, long limit) throws IOException {
        final MessageDigest hash;
        try {
            hash = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        byte[] buffer = new byte[64 * 1024];
        long size = 0;
        for (int read; (read = input.read(buffer)) != -1;) {
            size += read;
            if (size > limit) throw new IOException("Size exceeds limit");
            output.write(buffer, 0, read);
            hash.update(buffer, 0, read);
        }
        return new Digest(size, HexFormat.of().formatHex(hash.digest()));
    }

    static String safeFilename(String supplied) {
        if (supplied == null || supplied.length() > 512) throw new IllegalArgumentException("Invalid filename");
        var filename = supplied.replace('\\', '/');
        filename = filename.substring(filename.lastIndexOf('/') + 1);
        if (filename.isBlank() || filename.length() > 200 || filename.equals(".") || filename.equals("..")
                || filename.indexOf(':') >= 0 || filename.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Invalid filename");
        }
        return filename;
    }

    void storeRaw(UUID id, Path local, long size, String sha) throws IOException {
        putVerified(rawBucket, rawKey(id), local, new Digest(size, sha));
    }

    Input materialize(Queue.Job job, UUID attempt) throws IOException {
        if (!rawKey(job.id()).equals(job.srcKey())) throw new IOException("Invalid raw object reference");
        var target = new Input(Files.createTempDirectory(temporary, "worker-" + attempt + "-")
                .resolve(safeFilename(job.filename())));
        try {
            try (var output = Files.newOutputStream(target.path())) {
                readVerified(rawBucket, job.srcKey(), new Digest(job.size(), job.sha()), output);
            }
            return target;
        } catch (IOException | RuntimeException e) {
            try {
                target.close();
            } catch (IOException cleanup) {
                e.addSuppressed(cleanup);
            }
            throw e;
        }
    }

    void archive(UUID jobId, Path directory) throws IOException {
        var local = Files.createTempFile(temporary, "batch-", ".zip");
        try {
            try (var zip = new ZipOutputStream(Files.newOutputStream(local)); var paths = Files.walk(directory)) {
                for (Path path : paths.sorted().toList()) {
                    if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) continue;
                    if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid evidence entry");
                    var entry = new ZipEntry(directory.relativize(path).toString().replace('\\', '/'));
                    entry.setTime(0);
                    zip.putNextEntry(entry);
                    Files.copy(path, zip);
                    zip.closeEntry();
                }
            }
            try (var source = Files.newInputStream(local)) {
                putVerified(batchBucket, batchKey(jobId), local, copy(source, OutputStream.nullOutputStream(), Long.MAX_VALUE));
            }
        } finally {
            Files.deleteIfExists(local);
        }
    }

    void removeArchive(UUID id) throws IOException {
        try {
            minio.removeObject(RemoveObjectArgs.builder().bucket(batchBucket).object(batchKey(id)).build());
        } catch (Exception e) {
            throw new IOException("Batch archive cleanup failed", e);
        }
    }

    Digest fetchArchive(UUID id, Path file) throws IOException {
        return fetchArchive(id, batchKey(id), file);
    }

    static boolean validArchiveKey(UUID id, String key) {
        return key != null && key.matches("[A-Za-z0-9-]{32,36}/batch\\.zip")
                && Workbench.identity(key.substring(0, key.indexOf('/'))).equals(id.toString());
    }

    Digest fetchArchive(UUID id, String key, Path file) throws IOException {
        if (!validArchiveKey(id, key)) throw new IOException("Invalid batch archive key");
        try (var remote = minio.getObject(GetObjectArgs.builder().bucket(batchBucket).object(key).build());
             var output = Files.newOutputStream(file)) {
            String hash = remote.headers().get("x-amz-meta-sha256");
            String length = remote.headers().get("Content-Length");
            if (hash == null || !hash.matches("[0-9a-f]{64}") || length == null) {
                throw new IOException("Verified archive metadata unavailable");
            }
            long size = Long.parseLong(length);
            if (size <= 0 || size > 8L * 1024 * 1024 * 1024) throw new IOException("Invalid archive size");
            Digest actual = copy(remote, output, size);
            if (!actual.equals(new Digest(size, hash))) throw new IOException("Archive digest mismatch");
            return actual;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Evidence archive read failed", e);
        }
    }

    Digest governanceRaw(UUID id, String key) throws IOException {
        return copyOriginal(id, key, OutputStream.nullOutputStream());
    }

    Digest copyOriginal(UUID id, String key, OutputStream destination) throws IOException {
        if (!validOriginalKey(id, key)) {
            throw new IOException("Invalid original key");
        }
        try (var remote = minio.getObject(GetObjectArgs.builder().bucket(rawBucket).object(key).build())) {
            String hash = remote.headers().get("x-amz-meta-sha256");
            String length = remote.headers().get("Content-Length");
            if (hash == null || !hash.matches("[0-9a-f]{64}") || length == null) {
                throw new IOException("Verified original metadata unavailable");
            }
            long size = Long.parseLong(length);
            if (size <= 0) throw new IOException("Invalid original size");
            Digest actual = copy(remote, destination, size);
            if (!actual.equals(new Digest(size, hash))) throw new IOException("Original digest mismatch");
            return actual;
        } catch (ErrorResponseException error) {
            if ("NoSuchKey".equals(error.errorResponse().code())) return null;
            throw new IOException("Original read failed", error);
        } catch (IOException error) {
            throw error;
        } catch (Exception error) {
            throw new IOException("Original read failed", error);
        }
    }

    boolean restoreArchive(UUID id, String key, Path file, Digest expected) throws IOException {
        if (!validArchiveKey(id, key)) throw new IOException("Invalid batch archive key");
        return putVerified(batchBucket, key, file, expected);
    }

    boolean restoreOriginal(UUID id, String key, Path file, Digest expected) throws IOException {
        if (!validOriginalKey(id, key)) throw new IOException("Invalid original key");
        return putVerified(rawBucket, key, file, expected);
    }

    static boolean validOriginalKey(UUID id, String key) {
        return key != null && key.matches("[A-Za-z0-9-]{32,36}/(?:upload|orig)")
                && Workbench.identity(key.substring(0, key.indexOf('/'))).equals(id.toString());
    }

    void discardRestoreObject(UUID id, String key, boolean archive) throws IOException {
        if (!(archive ? validArchiveKey(id, key) : validOriginalKey(id, key))) throw new IOException("Invalid restore object key");
        try {
            minio.removeObject(RemoveObjectArgs.builder().bucket(archive ? batchBucket : rawBucket).object(key).build());
        } catch (Exception failure) {
            throw new IOException("Restore object cleanup failed", failure);
        }
    }

    private boolean putVerified(String bucket, String object, Path local, Digest expected) throws IOException {
        try {
            readVerified(bucket, object, expected, OutputStream.nullOutputStream());
            return false;
        } catch (MissingObject missing) {
            // A single reservation or a fenced task transaction owns this key.
        }
        try (var source = Files.newInputStream(local)) {
            minio.putObject(PutObjectArgs.builder().bucket(bucket).object(object)
                    .stream(source, expected.size(), PART_BYTES)
                    .userMetadata(java.util.Map.of("sha256", expected.sha()))
                    .contentType("application/octet-stream").build());
        } catch (Exception putFailure) {
            try {
                readVerified(bucket, object, expected, OutputStream.nullOutputStream());
                return true;
            } catch (IOException unknown) {
                putFailure.addSuppressed(unknown);
                throw new IOException("Object write could not be verified", putFailure);
            }
        }
        readVerified(bucket, object, expected, OutputStream.nullOutputStream());
        return true;
    }

    private void readVerified(String bucket, String object, Digest expected, OutputStream destination) throws IOException {
        try (var remote = minio.getObject(GetObjectArgs.builder().bucket(bucket).object(object).build())) {
            var actual = copy(remote, destination, expected.size());
            if (!actual.equals(expected)) throw new IOException("Object checksum or length mismatch");
        } catch (ErrorResponseException e) {
            if (e.errorResponse().code().equals("NoSuchKey")) throw new MissingObject();
            throw new IOException("Object read failed", e);
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Object read failed", e);
        }
    }

    private static class MissingObject extends IOException {}

    @Override
    public void close() throws Exception {
        minio.close();
    }
}
