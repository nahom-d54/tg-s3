package s3_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nahom-d54/tg-s3/internal/testutil"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/auth"
	"github.com/nahom-d54/tg-s3/internal/database"
	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/s3"
	"github.com/nahom-d54/tg-s3/internal/s3/sigv4"
	"github.com/nahom-d54/tg-s3/internal/security"
	"github.com/nahom-d54/tg-s3/internal/storage/backend/filesystem"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
)

type s3TestEnv struct {
	pool       *pgxpool.Pool
	core       *core.Service
	auth       *auth.Service
	queue      *jobs.Queue
	server     *httptest.Server
	client     *awss3.Client
	httpClient *http.Client
	accessKey  string
	secretKey  string
	userID     uuid.UUID
}

func setupS3Env(t *testing.T, encEnabled bool) *s3TestEnv {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping S3 integration test")
	}
	ctx := context.Background()
	pool, err := database.Open(ctx, dsn, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	testutil.AcquireDBLockForTest(t, pool)
	if _, err := database.MigrateUp(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE audit_events, jobs, upload_part_chunks, upload_parts, upload_sessions,
		object_chunks, objects, bucket_storage_bindings, storage_channels, buckets, access_keys, users CASCADE`); err != nil {
		t.Fatal(err)
	}
	_, _ = pool.Exec(ctx, `INSERT INTO system_settings (key, value) VALUES ('uploads_paused', 'false'::jsonb)
		ON CONFLICT (key) DO UPDATE SET value = 'false'::jsonb`)

	dir := t.TempDir()
	fs, err := filesystem.New(filepath.Join(dir, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{5}, 32)
	kr, err := encryption.NewKeyring(encryption.Options{Enabled: encEnabled, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	q := jobs.NewQueue(pool)
	coreSvc, err := core.NewService(core.Options{
		DB: pool, Backend: fs, Keyring: kr, Jobs: q,
		ChunkSize: 1024, MinPartSize: 1500, MaxPartSize: 10 << 20, MaxObjectSize: 10 << 20,
		MaxParts: 100, MaxKeys: 1000, BackendMaxAttempts: 2, BackendRetryBase: time.Millisecond,
		UploadSessionTTL: time.Hour, StagingDir: filepath.Join(dir, "staging"), StagingMaxBytes: 16 << 20, MaxConcurrentChunks: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := security.NewSecretBox(key)
	if err != nil {
		t.Fatal(err)
	}
	authSvc := auth.NewService(pool, secrets)
	user, err := authSvc.CreateUser(ctx, "s3user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	ak, err := authSvc.CreateAccessKey(ctx, user.ID, "test key")
	if err != nil {
		t.Fatal(err)
	}
	srv := &s3.Server{
		Core:   coreSvc,
		Auth:   authSvc,
		Region: "us-east-1",
	}
	ts := httptest.NewTLSServer(srv)
	t.Cleanup(ts.Close)

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithHTTPClient(ts.Client()),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(ak.AccessKeyID, ak.SecretAccessKey, "")),
	)
	if err != nil {
		t.Fatal(err)
	}
	client := awss3.NewFromConfig(awsCfg, func(o *awss3.Options) {
		o.BaseEndpoint = aws.String(ts.URL)
		o.UsePathStyle = true
		o.RetryMaxAttempts = 1
	})
	return &s3TestEnv{
		pool: pool, core: coreSvc, auth: authSvc, queue: q, server: ts, client: client, httpClient: ts.Client(),
		accessKey: ak.AccessKeyID, secretKey: ak.SecretAccessKey, userID: user.ID,
	}
}

func (e *s3TestEnv) drainJobs(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for {
		job, err := e.queue.Claim(ctx, "s3-test-worker", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if job == nil {
			return
		}
		var runErr error
		switch job.Type {
		case jobs.TypeDeleteObject:
			var p struct {
				ObjectID string `json:"object_id"`
			}
			_ = json.Unmarshal(job.Payload, &p)
			id, _ := uuid.Parse(p.ObjectID)
			runErr = e.core.DeleteObjectData(ctx, id)
		case jobs.TypeDeleteChunkRefs:
			var p core.DeleteChunkRefsPayload
			_ = json.Unmarshal(job.Payload, &p)
			runErr = e.core.DeleteChunkLocators(ctx, p.Chunks)
		case jobs.TypeCleanupUploadSession:
			var p struct {
				UploadSessionID string `json:"upload_session_id"`
			}
			_ = json.Unmarshal(job.Payload, &p)
			id, _ := uuid.Parse(p.UploadSessionID)
			runErr = e.core.CleanupUploadSession(ctx, id)
		default:
			runErr = fmt.Errorf("unexpected job type %s", job.Type)
		}
		if runErr != nil {
			t.Fatalf("job %s failed: %v", job.Type, runErr)
		}
		if err := e.queue.Complete(ctx, job.ID, "s3-test-worker"); err != nil {
			t.Fatal(err)
		}
	}
}

func apiErrorCode(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return ""
}

func TestS3EndToEndWithAWSSDK(t *testing.T) {
	env := setupS3Env(t, true)
	ctx := context.Background()
	c := env.client
	bucket := "sdk-bucket"

	if _, err := c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := c.HeadBucket(ctx, &awss3.HeadBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("HeadBucket: %v", err)
	}
	lb, err := c.ListBuckets(ctx, &awss3.ListBucketsInput{})
	if err != nil || len(lb.Buckets) != 1 || *lb.Buckets[0].Name != bucket {
		t.Fatalf("ListBuckets: %+v err=%v", lb, err)
	}
	// Duplicate bucket is a conflict.
	if _, err := c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String(bucket)}); apiErrorCode(err) != "BucketAlreadyOwnedByYou" {
		t.Fatalf("expected BucketAlreadyOwnedByYou, got %v", err)
	}

	// PutObject small body with metadata and content type.
	body := []byte("hello from aws sdk v2 to tg-s3!")
	putResp, err := c.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String("greeting.txt"),
		Body:        bytes.NewReader(body),
		ContentType: aws.String("text/plain"),
		Metadata:    map[string]string{"author": "sdk", "mixed": "Case"},
	})
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if putResp.ETag == nil || *putResp.ETag == "" {
		t.Fatal("missing ETag")
	}
	getOut, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("greeting.txt")})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	gotBody, _ := io.ReadAll(getOut.Body)
	getOut.Body.Close()
	if !bytes.Equal(gotBody, body) {
		t.Fatalf("body mismatch: %q", gotBody)
	}
	if aws.ToString(getOut.ContentType) != "text/plain" || getOut.Metadata["author"] != "sdk" {
		t.Fatalf("headers: ct=%q meta=%v", aws.ToString(getOut.ContentType), getOut.Metadata)
	}
	if aws.ToString(getOut.ETag) != aws.ToString(putResp.ETag) {
		t.Fatalf("etag mismatch: %q vs %q", aws.ToString(getOut.ETag), aws.ToString(putResp.ETag))
	}

	head, err := c.HeadObject(ctx, &awss3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("greeting.txt")})
	if err != nil || aws.ToInt64(head.ContentLength) != int64(len(body)) {
		t.Fatalf("HeadObject: %+v err=%v", head, err)
	}

	// Range request.
	rng, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("greeting.txt"), Range: aws.String("bytes=6-9")})
	if err != nil {
		t.Fatalf("range GetObject: %v", err)
	}
	rngBody, _ := io.ReadAll(rng.Body)
	rng.Body.Close()
	if string(rngBody) != "from" || aws.ToString(rng.ContentRange) != fmt.Sprintf("bytes 6-9/%d", len(body)) {
		t.Fatalf("range body=%q content-range=%q", rngBody, aws.ToString(rng.ContentRange))
	}
	// Unsatisfiable range returns InvalidRange.
	_, err = c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("greeting.txt"), Range: aws.String("bytes=999-1000")})
	if apiErrorCode(err) != "InvalidRange" {
		t.Fatalf("expected InvalidRange, got %v", err)
	}

	// Conditional Put IfNoneMatch=* must fail.
	_, err = c.PutObject(ctx, &awss3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("greeting.txt"),
		Body: bytes.NewReader([]byte("nope")), IfNoneMatch: aws.String("*"),
	})
	if apiErrorCode(err) != "PreconditionFailed" {
		t.Fatalf("expected PreconditionFailed, got %v", err)
	}
	env.drainJobs(t)

	// Missing object yields NoSuchKey.
	_, err = c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("missing")})
	if apiErrorCode(err) != "NoSuchKey" {
		t.Fatalf("expected NoSuchKey, got %v", err)
	}

	// Large multi-chunk object (exceeds 1024 test chunk size) with streaming body.
	large := bytes.Repeat([]byte("0123456789abcdef"), 1024) // 16 KiB
	if _, err := c.PutObject(ctx, &awss3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("dir/large.bin"), Body: bytes.NewReader(large),
	}); err != nil {
		t.Fatalf("PutObject large: %v", err)
	}
	largeOut, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("dir/large.bin")})
	if err != nil {
		t.Fatal(err)
	}
	largeGot, _ := io.ReadAll(largeOut.Body)
	largeOut.Body.Close()
	if !bytes.Equal(largeGot, large) {
		t.Fatal("large object mismatch")
	}

	// More keys for listing.
	for _, k := range []string{"dir/a.txt", "dir/b.txt", "other/x.txt", "zzz"} {
		if _, err := c.PutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(k), Body: strings.NewReader("v")}); err != nil {
			t.Fatalf("put %s: %v", k, err)
		}
	}
	seen := map[string]bool{}
	var token *string
	for i := 0; i < 20; i++ {
		in := &awss3.ListObjectsV2Input{Bucket: aws.String(bucket), Delimiter: aws.String("/"), MaxKeys: aws.Int32(2)}
		if token != nil {
			in.ContinuationToken = token
		}
		out, err := c.ListObjectsV2(ctx, in)
		if err != nil {
			t.Fatalf("ListObjectsV2: %v", err)
		}
		for _, o := range out.Contents {
			seen[*o.Key] = true
		}
		for _, p := range out.CommonPrefixes {
			seen["prefix:"+*p.Prefix] = true
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		token = out.NextContinuationToken
	}
	for _, want := range []string{"prefix:dir/", "prefix:other/", "greeting.txt", "zzz"} {
		if !seen[want] {
			t.Fatalf("listing missing %q: %v", want, seen)
		}
	}
	pref, err := c.ListObjectsV2(ctx, &awss3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: aws.String("dir/")})
	if err != nil || len(pref.Contents) != 3 {
		t.Fatalf("prefix listing: %+v err=%v", pref, err)
	}
	v1List, err := c.ListObjects(ctx, &awss3.ListObjectsInput{Bucket: aws.String(bucket), Prefix: aws.String("dir/")})
	if err != nil || len(v1List.Contents) != 3 {
		t.Fatalf("ListObjects v1: %+v err=%v", v1List, err)
	}

	// Multipart upload through the SDK.
	mp, err := c.CreateMultipartUpload(ctx, &awss3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	uploadID := aws.ToString(mp.UploadId)
	part1 := bytes.Repeat([]byte("P"), 3000)
	part2 := bytes.Repeat([]byte("Q"), 1200)
	up1, err := c.UploadPart(ctx, &awss3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), UploadId: aws.String(uploadID),
		PartNumber: aws.Int32(1), Body: bytes.NewReader(part1),
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	up2, err := c.UploadPart(ctx, &awss3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), UploadId: aws.String(uploadID),
		PartNumber: aws.Int32(2), Body: bytes.NewReader(part2),
	})
	if err != nil {
		t.Fatalf("UploadPart 2: %v", err)
	}
	listParts, err := c.ListParts(ctx, &awss3.ListPartsInput{
		Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), UploadId: aws.String(uploadID),
	})
	if err != nil || len(listParts.Parts) != 2 {
		t.Fatalf("ListParts: %+v err=%v", listParts, err)
	}
	listUploads, err := c.ListMultipartUploads(ctx, &awss3.ListMultipartUploadsInput{Bucket: aws.String(bucket)})
	if err != nil || len(listUploads.Uploads) != 1 {
		t.Fatalf("ListMultipartUploads: %+v err=%v", listUploads, err)
	}
	complete, err := c.CompleteMultipartUpload(ctx, &awss3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), UploadId: aws.String(uploadID),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: up1.ETag},
			{PartNumber: aws.Int32(2), ETag: up2.ETag},
		}},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	if !strings.HasSuffix(aws.ToString(complete.ETag), `-2"`) {
		t.Fatalf("multipart etag = %q", aws.ToString(complete.ETag))
	}
	mpOut, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("multipart.bin")})
	if err != nil {
		t.Fatal(err)
	}
	mpGot, _ := io.ReadAll(mpOut.Body)
	mpOut.Body.Close()
	if !bytes.Equal(mpGot, append(append([]byte(nil), part1...), part2...)) {
		t.Fatal("multipart body mismatch")
	}

	// Abort another multipart upload.
	mp2, err := c.CreateMultipartUpload(ctx, &awss3.CreateMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String("aborted.bin")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.UploadPart(ctx, &awss3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("aborted.bin"), UploadId: mp2.UploadId,
		PartNumber: aws.Int32(1), Body: bytes.NewReader(bytes.Repeat([]byte("A"), 1600)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AbortMultipartUpload(ctx, &awss3.AbortMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("aborted.bin"), UploadId: mp2.UploadId,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	env.drainJobs(t)

	// CopyObject.
	copyOut, err := c.CopyObject(ctx, &awss3.CopyObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("copied/greeting.txt"),
		CopySource: aws.String(bucket + "/greeting.txt"),
	})
	if err != nil {
		t.Fatalf("CopyObject: %v", err)
	}
	if aws.ToString(copyOut.CopyObjectResult.ETag) != aws.ToString(putResp.ETag) {
		t.Fatalf("copy etag mismatch")
	}
	copyGet, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("copied/greeting.txt")})
	if err != nil {
		t.Fatal(err)
	}
	copyBody, _ := io.ReadAll(copyGet.Body)
	copyGet.Body.Close()
	if !bytes.Equal(copyBody, body) || copyGet.Metadata["author"] != "sdk" {
		t.Fatalf("copy mismatch body=%q meta=%v", copyBody, copyGet.Metadata)
	}

	// Presigned GET and PUT.
	presigner := awss3.NewPresignClient(c)
	presignedGet, err := presigner.PresignGetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("greeting.txt")})
	if err != nil {
		t.Fatalf("PresignGetObject: %v", err)
	}
	resp, err := env.httpClient.Get(presignedGet.URL)
	if err != nil {
		t.Fatal(err)
	}
	presignedBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(presignedBody, body) {
		t.Fatalf("presigned GET status=%d body=%q", resp.StatusCode, presignedBody)
	}
	presignedPut, err := presigner.PresignPutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("presigned-put.txt")})
	if err != nil {
		t.Fatalf("PresignPutObject: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPut, presignedPut.URL, strings.NewReader("put via presign"))
	putHTTP, err := env.httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	putHTTP.Body.Close()
	if putHTTP.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT status=%d", putHTTP.StatusCode)
	}
	checkPut, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("presigned-put.txt")})
	if err != nil {
		t.Fatal(err)
	}
	checkPutBody, _ := io.ReadAll(checkPut.Body)
	checkPut.Body.Close()
	if string(checkPutBody) != "put via presign" {
		t.Fatalf("presigned PUT body = %q", checkPutBody)
	}

	// DeleteObjects batch through SDK.
	delOut, err := c.DeleteObjects(ctx, &awss3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("zzz")}, {Key: aws.String("greeting.txt")},
		}},
	})
	if err != nil {
		t.Fatalf("DeleteObjects: %v", err)
	}
	if len(delOut.Deleted) != 2 || len(delOut.Errors) != 0 {
		t.Fatalf("DeleteObjects result: %+v", delOut)
	}
	env.drainJobs(t)
	if _, err := c.HeadObject(ctx, &awss3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("zzz")}); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		// HEAD errors surface as NotFound status code via smithy; accept either.
		if err == nil {
			t.Fatal("deleted object still exists")
		}
	}

	// Wrong secret must fail with SignatureDoesNotMatch.
	badCfg, _ := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithHTTPClient(env.httpClient),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(env.accessKey, "wrong-secret", "")),
	)
	badClient := awss3.NewFromConfig(badCfg, func(o *awss3.Options) {
		o.BaseEndpoint = aws.String(env.server.URL)
		o.UsePathStyle = true
		o.RetryMaxAttempts = 1
	})
	_, err = badClient.HeadBucket(ctx, &awss3.HeadBucketInput{Bucket: aws.String(bucket)})
	var apiErr smithy.APIError
	// HEAD errors have no XML body, so the SDK reports generic Forbidden.
	if !errors.As(err, &apiErr) || (apiErr.ErrorCode() != "SignatureDoesNotMatch" && apiErr.ErrorCode() != "Forbidden" && apiErr.ErrorCode() != "403") {
		t.Fatalf("expected SignatureDoesNotMatch/Forbidden, got %v", err)
	}
}

func TestS3StreamingUploadAndConditionals(t *testing.T) {
	env := setupS3Env(t, true)
	ctx := context.Background()
	c := env.client
	bucket := "stream-bucket"
	if _, err := c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("streaming-checksum-trailer-"), 400) // ~11 KiB, multi-chunk
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(payload)
		_ = pw.Close()
	}()
	if _, err := c.PutObject(ctx, &awss3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("streamed.bin"),
		Body:   pr,
	}); err != nil {
		t.Fatalf("streaming PutObject: %v", err)
	}
	out, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("streamed.bin")})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(out.Body)
	out.Body.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("streamed body mismatch: got %d want %d", len(got), len(payload))
	}

	// Conditional GET semantics through a presigned URL (unsigned extra headers).
	presigner := awss3.NewPresignClient(c)
	presigned, err := presigner.PresignGetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("streamed.bin")})
	if err != nil {
		t.Fatal(err)
	}
	etag := aws.ToString(out.ETag)
	if etag == "" {
		// HEAD to fetch etag if GetObject output was reused above.
		head, err := c.HeadObject(ctx, &awss3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("streamed.bin")})
		if err != nil {
			t.Fatal(err)
		}
		etag = aws.ToString(head.ETag)
	}
	do := func(headers map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, presigned.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	if resp := do(map[string]string{"If-None-Match": etag}); resp.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match matching: status = %d", resp.StatusCode)
	}
	if resp := do(map[string]string{"If-Match": `"not-the-etag"`}); resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("If-Match wrong: status = %d", resp.StatusCode)
	}
	if resp := do(map[string]string{"If-Modified-Since": time.Now().Add(24 * time.Hour).UTC().Format(http.TimeFormat)}); resp.StatusCode != http.StatusNotModified {
		t.Fatalf("If-Modified-Since future: status = %d", resp.StatusCode)
	}
	if resp := do(map[string]string{"If-Match": etag}); resp.StatusCode != http.StatusOK {
		t.Fatalf("If-Match correct: status = %d", resp.StatusCode)
	}
	if resp := do(nil); resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(payload)) {
		t.Fatalf("plain presigned GET: status=%d cl=%d", resp.StatusCode, resp.ContentLength)
	}
	// An expired presigned URL is rejected with AccessDenied.
	expiredURL, err := sigv4.Presign(sigv4.PresignInput{
		Method: http.MethodGet, Scheme: "https", Host: strings.TrimPrefix(env.server.URL, "https://"),
		Path: "/stream-bucket/streamed.bin", AccessKeyID: env.accessKey, SecretKey: env.secretKey,
		Region: "us-east-1", Expires: time.Minute, Now: time.Now().UTC().Add(-2 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	expiredResp, err := env.httpClient.Get(expiredURL)
	if err != nil {
		t.Fatal(err)
	}
	expiredBody, _ := io.ReadAll(expiredResp.Body)
	expiredResp.Body.Close()
	if expiredResp.StatusCode != http.StatusForbidden || !strings.Contains(string(expiredBody), "AccessDenied") {
		t.Fatalf("expired presign status=%d body=%s", expiredResp.StatusCode, expiredBody)
	}
}

func TestS3EncryptionDisabledWorks(t *testing.T) {
	env := setupS3Env(t, false)
	ctx := context.Background()
	c := env.client
	bucket := "plain-bucket"
	if _, err := c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatal(err)
	}
	payload := []byte("stored without application-level encryption")
	if _, err := c.PutObject(ctx, &awss3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("plain.txt"), Body: bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	out, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("plain.txt")})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(out.Body)
	out.Body.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("body mismatch: %q", got)
	}
	// Inspect manifest: encryption.enabled must be false.
	obj, err := env.core.HeadObject(ctx, bucket, "plain.txt")
	if err != nil || obj.Encryption.Enabled {
		t.Fatalf("expected plaintext object: %+v err=%v", obj.Encryption, err)
	}
}

func TestS3AccessControlBetweenUsers(t *testing.T) {
	env := setupS3Env(t, true)
	ctx := context.Background()
	bucket := "private-bucket"
	if _, err := env.client.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatal(err)
	}
	user2, err := env.auth.CreateUser(ctx, "other@example.com")
	if err != nil {
		t.Fatal(err)
	}
	key2, err := env.auth.CreateAccessKey(ctx, user2.ID, "other key")
	if err != nil {
		t.Fatal(err)
	}
	cfg2, _ := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithHTTPClient(env.httpClient),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(key2.AccessKeyID, key2.SecretAccessKey, "")),
	)
	client2 := awss3.NewFromConfig(cfg2, func(o *awss3.Options) {
		o.BaseEndpoint = aws.String(env.server.URL)
		o.UsePathStyle = true
		o.RetryMaxAttempts = 1
	})
	if _, err := client2.HeadBucket(ctx, &awss3.HeadBucketInput{Bucket: aws.String(bucket)}); apiErrorCode(err) != "403" && !strings.Contains(fmt.Sprint(err), "AccessDenied") && !strings.Contains(fmt.Sprint(err), "Forbidden") {
		t.Fatalf("expected access denied, got %v", err)
	}
	if _, err := client2.PutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("x"), Body: strings.NewReader("x")}); apiErrorCode(err) != "403" && !strings.Contains(fmt.Sprint(err), "AccessDenied") && !strings.Contains(fmt.Sprint(err), "Forbidden") {
		t.Fatalf("expected access denied on put, got %v", err)
	}
}

func tsClient(env *s3TestEnv) *http.Client { return env.httpClient }
