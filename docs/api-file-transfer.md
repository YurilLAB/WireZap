# API file transfer

Enable **File Transfer Enabled** in the API options and configure a transfer directory for the authenticated `core/other/fileUpload` and `core/other/fileDownload` operations. Use a directory writable by the WireZap account and keep its contents under that account's control. Specify its physical path, including any parent directories. WireZap rejects symbolic links in the path to the transfer directory, intermediate directories and the requested filename.

Uploads require POST and accept UTF-8 text. Each upload replaces the destination atomically with an owner-readable and owner-writable file. Downloads return the bytes of a regular file beneath the transfer directory.

These operations require a Java filesystem provider with secure directory handles. The default Linux provider supports them. The standard Windows Java provider lacks these handles, so both endpoints return `bad_other` on Windows. For workflows that need these endpoints, run the WireZap process on a supported provider.

On a filesystem separate from the JVM temporary directory, create the transfer directory and any destination subdirectories ahead of time. Existing directories support both uploads and downloads. To let WireZap create missing directories itself, select a JVM temporary directory on the same filesystem with `-Djava.io.tmpdir`. WireZap records the reason for provider or cross-filesystem errors in its application log.
