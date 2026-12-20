package io.xdr.rasp.sinks;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.io.File;
import java.nio.file.Path;
import java.util.Objects;
import java.util.zip.ZipEntry;

/**
 * Filesystem and archive extraction interceptor for {@code FileInputStream},
 * {@code FileOutputStream}, NIO {@link Path}, and {@link ZipEntry} (path traversal &amp; Zip-Slip).
 */
public final class FileInterceptor {

    private final RaspRuntimeClient client;

    public FileInterceptor(RaspRuntimeClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    public Verdict checkFileRead(String path) {
        return checkFileAccess(path, false, null);
    }

    public Verdict checkFileRead(File file) {
        return file == null ? Verdict.allow() : checkFileAccess(file.getPath(), false, null);
    }

    public Verdict checkFileWrite(String path) {
        return checkFileAccess(path, true, null);
    }

    public Verdict checkFileWrite(File file) {
        return file == null ? Verdict.allow() : checkFileAccess(file.getPath(), true, null);
    }

    public Verdict checkPath(Path path, boolean write) {
        return path == null ? Verdict.allow() : checkFileAccess(path.toString(), write, null);
    }

    /** Guards archive extraction against Zip-Slip path escape outside {@code extractionRoot}. */
    public Verdict checkZipEntry(Path extractionRoot, ZipEntry entry) {
        if (entry == null) {
            return Verdict.allow();
        }
        String root = extractionRoot == null ? null : extractionRoot.toString();
        return checkZipEntry(root, entry.getName());
    }

    /** Guards archive extraction against Zip-Slip path escape outside {@code extractionRoot}. */
    public Verdict checkZipEntry(String extractionRoot, String entryName) {
        return checkFileAccess(entryName, true, extractionRoot);
    }

    public Verdict checkFileAccess(String path, boolean write, String archiveRoot) {
        if (path == null || path.isEmpty()) {
            return Verdict.allow();
        }
        Verdict verdict =
                client.evaluateFileAccess(ContextHolder.current(), path, write, archiveRoot);
        client.enforceVerdict(verdict, "FileAccess sink (" + path + ")", null);
        return verdict;
    }
}
