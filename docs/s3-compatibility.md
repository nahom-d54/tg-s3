# S3 Compatibility Matrix

tg-s3 implements **behavioral** S3 compatibility for common workflows: SigV4
canonicalization, presigned query auth, XML shapes/namespaces, status/error
codes, headers, pagination, ranges, and conditional requests. It is not a
complete S3 replacement.

Tested in CI-style integration tests with the real **AWS SDK for Go v2**
(`service/s3` v1.119.x): bucket lifecycle, Put/Get/Head/Delete, metadata and
content type, range GET, invalid range, conditional PUT, `ListObjectsV2`
delimiter + continuation token pagination, multipart create/upload/list/complete/
abort, CopyObject, presigned GET/PUT, batch DeleteObjects, streaming
`aws-chunked` upload with trailing checksum (`STREAMING-UNSIGNED-PAYLOAD-TRAILER`
over TLS), and SigV4 failures.

## Operations

| Operation / feature | Status | Notes |
| --- | --- | --- |
| SigV4 header authentication | ✅ | AWS4-HMAC-SHA256, `x-amz-date`/`Date`, 15-minute skew, region/service scope validation, content-length/host handling |
| Presigned URL verification | ✅ | Query auth, expiry up to 7 days, `UNSIGNED-PAYLOAD` (or signed payload hash header) |
| Presigned URL generation | ✅ | Management API `POST /api/v1/presign`; also any standard S3 presigner works against the gateway |
| `aws-chunked` streaming payloads | ✅ | Signed chunks (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`), signed trailers, unsigned trailers (`STREAMING-UNSIGNED-PAYLOAD-TRAILER`), trailer checksum validation, decoded-content-length check |
| `CreateBucket` | ✅ | optional `LocationConstraint` XML accepted; valid S3 bucket names enforced |
| `DeleteBucket` | ✅ | 409 `BucketNotEmpty` if live objects or active multipart uploads exist; soft delete |
| `HeadBucket` | ✅ | includes `x-amz-bucket-region` |
| `ListBuckets` | ✅ | scoped to the calling access key's user |
| `GetBucketLocation` | ✅ | returns bucket region |
| `GetBucketVersioning` | ✅ (empty config) | reports unversioned state; versioning is not implemented |
| `PutObject` | ✅ | streaming, bounded memory/staging, optional encryption; `Content-Length` checked when provided |
| `GetObject` / `HeadObject` | ✅ | streaming; only `AVAILABLE` objects; encrypted chunks decrypted and verified |
| `DeleteObject` | ✅ | idempotent 204; physical cleanup asynchronous |
| Batch `DeleteObjects` (`POST ?delete`) | ✅ | up to 1000 keys, quiet mode, per-key error results, optional Content-MD5 validation |
| `ListObjectsV2` | ✅ | prefix, delimiter/common prefixes, `start-after`, opaque continuation token, `max-keys` (0..1000), `encoding-type=url` |
| `ListObjects` (V1) | ✅ basic | marker as `start-after`; `NextMarker` returned on truncation |
| Multipart upload lifecycle | ✅ | Create, UploadPart (including part replacement), UploadPartCopy ❌, Complete, Abort, ListParts, ListMultipartUploads |
| HTTP Range requests | ✅ | single byte range (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`); 206/`Content-Range`; 416 `InvalidRange` with `bytes */size`; multi-range unsupported |
| Conditional GET/HEAD | ✅ | `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` (304/412) |
| Conditional PUT | ✅ | `If-None-Match: *`, `If-Match` (etag or `*`) checked atomically at commit |
| `CopyObject` | ✅ | streaming read/rewrite; `x-amz-metadata-directive` COPY/REPLACE; `x-amz-copy-source-range` ❌ |
| ETag semantics | ✅ | MD5 for simple upload; multipart `md5(part md5s)-N`; conditional matching |
| Content-MD5 validation | ✅ | PutObject, UploadPart, DeleteObjects |
| `x-amz-checksum-*` validation | ✅ | CRC32, CRC32C, SHA1, SHA256 headers and streaming trailers validated; checksums are not echoed on GET/PUT responses and CRC64NVME is ignored |
| User metadata (`x-amz-meta-*`) | ✅ | stored normalized lowercase; 8 KiB limit |
| Virtual-host addressing | ✅ optional | enable `S3_VIRTUAL_HOST_DOMAIN`; path-style is default and recommended |
| `Expect: 100-continue` | ✅ | handled by Go net/http server |
| Request IDs / XML errors | ✅ | `x-amz-request-id`, `x-amz-id-2`, S3 XML error body, HEAD errors bodyless |
| Server-side encryption headers (SSE-S3/KMS/C) | ❌ | tg-s3 has its own optional application-level encryption; use TLS for transport |
| Object versioning / `ListObjectVersions` | ❌ | overwrites use internal generations; only live version visible |
| Bucket policies / ACLs / public access | ❌ | access is owner-user based; management admin token controls administration |
| Lifecycle rules | ❌ | upload expiration and cleanup exist internally, no S3 lifecycle API |
| Object Lock / retention / legal hold | ❌ | not implemented |
| Object tagging | ❌ | returns 501 NotImplemented |
| Bucket tagging / CORS / website / notification | ❌ | not implemented |
| `SelectObjectContent` | ❌ | not implemented |
| Multi-range downloads | ❌ | 416 InvalidRange |
| `UploadPartCopy` | ❌ | not implemented |
| Requester pays, request payer, accelerate, inventory, analytics, metrics | ❌ | not implemented |
| AWS Signature v2 / anonymous access | ❌ | SigV4 only; all requests require an access key |
| Temporary STS credentials / session tokens | ❌ | only long-lived encrypted access keys; presigned URLs work |

## Behavior notes

- **Path-style addressing** is the default. Custom endpoints should configure
  clients accordingly (`UsePathStyle = true` in AWS SDK Go v2,
  `force_path_style = true` in rclone, path-style in SDKs/boto3).
- **Presigned PUT** requests use the standard unsigned-payload presign
  semantics; body integrity for presigned PUT relies on TLS and client/origin
  trust (same as AWS S3). Non-presigned requests verify `x-amz-content-sha256`
  and streaming signatures/checksums.
- **Checksum mismatch** for `x-amz-content-sha256` returns
  `XAmzContentSHA256Mismatch`; checksum header/trailer mismatch returns
  `BadDigest`; `Content-MD5` mismatch returns `BadDigest`.
- **Unsupported features** generally return `NotImplemented` (501) or
  `MethodNotAllowed` (405) with S3 XML; check client settings if a feature is
  probed automatically.
- **Bucket ownership** is enforced per application user. An access key can only
  see and operate buckets owned by its user.
- **Paused uploads**: `PutObject` and `CreateMultipartUpload` return 503
  `ServiceUnavailable` while an administrator pauses uploads; existing uploads
  and downloads continue.
- **Error status mapping**: NoSuchBucket 404, NoSuchKey 404, NoSuchUpload 404,
  EntityTooLarge 400, EntityTooSmall 400, InvalidPart 400, PreconditionFailed
  412, AccessDenied/InvalidAccessKeyId/SignatureDoesNotMatch 403, etc.

## Testing with real clients

The integration tests in `internal/s3` use AWS SDK for Go v2 against a real
`httptest` TLS server, a real PostgreSQL database, and the filesystem backend
with small chunk sizes. AWS CLI and rclone follow the same SigV4/S3 wire
protocol; report any client-specific gap with a request capture. See
[development.md](development.md) for running integration tests.
