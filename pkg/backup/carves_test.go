package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/config"
)

// bucketServer stores objects as "bucket/key". It fails requests while down.
type bucketServer struct {
	mu      sync.Mutex
	objects map[string][]byte
	down    bool
	url     string
}

func newBucketServer(t *testing.T) *bucketServer {
	t.Helper()
	b := &bucketServer{objects: map[string][]byte{}}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	b.url = srv.URL
	return b
}

func (b *bucketServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	name := strings.TrimPrefix(r.URL.Path, "/")
	data, exists := b.objects[name]
	fail := func(status int, code string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, "<Error><Code>%s</Code></Error>", code)
	}
	switch {
	case b.down:
		fail(http.StatusForbidden, "AccessDenied")
	case r.Method == http.MethodPut && exists && r.Header.Get("If-None-Match") == "*":
		fail(http.StatusPreconditionFailed, "PreconditionFailed")
	case r.Method == http.MethodPut:
		b.objects[name], _ = io.ReadAll(r.Body)
	case !exists:
		fail(http.StatusNotFound, "NoSuchKey")
	default:
		_, _ = w.Write(data)
	}
}

func (b *bucketServer) carver(bucket string) *carves.CarverS3 {
	return &carves.CarverS3{S3Config: config.S3Carver{Bucket: bucket}, Client: s3.NewFromConfig(aws.Config{
		Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("A", "S", ""),
	}, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(b.url)
		o.UsePathStyle = true
	})}
}

// storeCarve stores a carve as osctrl-tls does and returns its blocks.
func storeCarve(t *testing.T, db *gorm.DB, s3 *carves.CarverS3, session string, blocks int) [][]byte {
	t.Helper()
	kind := config.CarverDB
	if s3 != nil {
		kind = config.CarverS3
	}
	c := &carves.Carves{DB: db, Carver: kind, S3: s3}
	require.NoError(t, c.CreateCarve(carves.CarvedFile{
		CarveID: session, SessionID: session, UUID: "N", Environment: "dev", Path: "/a/b", Carver: kind, TotalBlocks: blocks,
	}))
	var out [][]byte
	for i := range blocks {
		block := bytes.Repeat([]byte{byte(i), 0, 255}, 1000+i)
		data := base64.StdEncoding.EncodeToString(block)
		require.NoError(t, c.CreateBlock(c.InitiateBlock("dev", "N", "r", session, data, i, 1), "N", data))
		out = append(out, block)
	}
	return out
}

func TestCarvesInS3(t *testing.T) {
	ctx := context.Background()
	for _, engine := range engines() {
		t.Run(engine, func(t *testing.T) {
			old, source := newBucketServer(t), migratedDB(t, engine)
			blocks := storeCarve(t, source, old.carver("old"), "s1", 3)
			storeCarve(t, source, nil, "in-db", 2)
			// Downloaded once, so it was joined in S3 too.
			archive := "s3://old/dev:N:s1:/a/b.tar"
			require.NoError(t, source.Model(&carves.CarvedFile{}).Where("session_id = ?", "s1").
				Updates(map[string]any{"archived": true, "archive_path": archive}).Error)

			file, m := write(t, source, Options{Carves: old.carver("old")})
			require.Empty(t, m.Warnings)
			require.EqualValues(t, 3, m.CarveFiles.Files)
			checked, err := Check(bytes.NewReader(file))
			require.NoError(t, err)
			require.Equal(t, m.CarveFiles, checked.CarveFiles)

			// Into another bucket, which already has one of them.
			fresh, target := newBucketServer(t), emptyDB(t, engine)
			fresh.objects["new/dev:N:s1:1"] = blocks[1]
			_, err = Restore(ctx, target, bytes.NewReader(file), RestoreOptions{Carves: fresh.carver("new")})
			require.NoError(t, err)
			require.Len(t, fresh.objects, 3)
			c := &carves.Carves{DB: target, Carver: config.CarverS3, S3: fresh.carver("new")}
			rows, err := c.GetBlocks("s1")
			require.NoError(t, err)
			require.Len(t, rows, 3)
			for i, row := range rows {
				require.Equal(t, fmt.Sprintf("s3://new/dev:N:s1:%d", i), row.Data)
				data, err := c.S3.ReadURL(ctx, row.Data)
				require.NoError(t, err)
				require.Equal(t, blocks[i], data)
			}
			// The joined file is made again on the next download.
			carve, err := c.GetBySession("s1")
			require.NoError(t, err)
			require.False(t, carve.Archived)
			require.Empty(t, carve.ArchivePath)
			rows, err = c.GetBlocks("in-db")
			require.NoError(t, err)
			require.NotContains(t, rows[0].Data, "s3://")
		})
	}
}

func TestCarvesInS3LeftOut(t *testing.T) {
	ctx := context.Background()
	bucket, source := newBucketServer(t), migratedDB(t, "sqlite")
	storeCarve(t, source, bucket.carver("old"), "s1", 2)

	// Without the files, the rows stay as they are, for a bucket that is still there.
	file, m := write(t, source, Options{})
	require.Nil(t, m.CarveFiles)
	require.Len(t, m.Warnings, 1)
	require.Contains(t, m.Warnings[0], "1 carves")
	target := emptyDB(t, "sqlite")
	require.NoError(t, restore(target, file))
	var row carves.CarvedBlock
	require.NoError(t, target.First(&row).Error)
	require.Equal(t, "s3://old/dev:N:s1:0", row.Data)

	// With the files, a restore must be told to leave them out.
	file, _ = write(t, source, Options{Carves: bucket.carver("old")})
	for _, dry := range []bool{true, false} {
		target = emptyDB(t, "sqlite")
		_, err := Restore(ctx, target, bytes.NewReader(file), RestoreOptions{DryRun: dry})
		require.ErrorContains(t, err, "2 files of carves")
		require.False(t, target.Migrator().HasTable("carved_blocks"))
	}
	_, err := Restore(ctx, target, bytes.NewReader(file), RestoreOptions{SkipCarves: true, Carves: bucket.carver("new")})
	require.NoError(t, err)
	require.Len(t, bucket.objects, 2)
	require.NoError(t, target.First(&row).Error)
	require.Equal(t, "s3://old/dev:N:s1:0", row.Data)
}

func TestCarveFilesMissingOrUnreadable(t *testing.T) {
	bucket, source := newBucketServer(t), migratedDB(t, "sqlite")
	storeCarve(t, source, bucket.carver("old"), "s1", 3)
	delete(bucket.objects, "old/dev:N:s1:1")
	file, m := write(t, source, Options{Carves: bucket.carver("old")})
	require.EqualValues(t, 2, m.CarveFiles.Files)
	require.Len(t, m.Warnings, 1)
	require.Contains(t, m.Warnings[0], "dev:N:s1:1")

	// A bucket that cannot be read is not the same as files that are gone.
	bucket.down = true
	_, err := Write(context.Background(), source, io.Discard, Options{Carves: bucket.carver("old")})
	require.ErrorContains(t, err, "AccessDenied")
	// A bucket that cannot be written leaves the database empty.
	target := emptyDB(t, "sqlite")
	_, err = Restore(context.Background(), target, bytes.NewReader(file), RestoreOptions{Carves: bucket.carver("new")})
	require.ErrorContains(t, err, "AccessDenied")
	require.NoError(t, checkTarget(target))
	bucket.down = false
	_, err = Restore(context.Background(), target, bytes.NewReader(file), RestoreOptions{Carves: bucket.carver("new")})
	require.NoError(t, err)

	// Another file with the same name in the bucket is not replaced, or taken for ours.
	bucket.objects["new/dev:N:s1:0"] = []byte("other")
	target = emptyDB(t, "sqlite")
	_, err = Restore(context.Background(), target, bytes.NewReader(file), RestoreOptions{Carves: bucket.carver("new")})
	require.ErrorContains(t, err, "different")
	require.NoError(t, checkTarget(target))
	require.Equal(t, "other", string(bucket.objects["new/dev:N:s1:0"]))

	entries := unpack(t, file)
	at := slices.IndexFunc(entries, func(e entry) bool { return strings.HasPrefix(e.name, "carves/") })
	require.Positive(t, at)
	changed := slices.Clone(entries)
	changed[at].data = append([]byte{9}, changed[at].data[1:]...)
	for name, bad := range map[string][]byte{
		"changed": pack(t, changed),
		"missing": pack(t, slices.Delete(slices.Clone(entries), at, at+1)),
		"extra":   pack(t, slices.Insert(slices.Clone(entries), at, entry{"carves/x", nil})),
	} {
		_, err := Check(bytes.NewReader(bad))
		require.ErrorContains(t, err, "files of carves", name)
	}
}
