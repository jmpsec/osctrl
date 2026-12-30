package carves

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/jmpsec/osctrl/pkg/config"
)

func TestFindOrphansRejectsNonS3Carver(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory"), &gorm.Config{})
	require.NoError(t, err)
	m := CreateFileCarves(db, config.CarverDB, nil)

	_, err = m.FindOrphans(context.Background(), "prod", time.Time{})
	require.ErrorIs(t, err, ErrOrphanScanUnsupported)
}

func TestReferencedS3KeysIncludesBlocksAndArchives(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory"), &gorm.Config{})
	require.NoError(t, err)
	m := CreateFileCarves(db, config.CarverS3, &CarverS3{S3Config: config.S3Carver{Bucket: "bucket"}})

	require.NoError(t, db.Create(&CarvedBlock{
		Environment: "prod", Carver: config.CarverS3, Data: "s3://bucket/env:uuid:session:0",
	}).Error)
	require.NoError(t, db.Create(&CarvedFile{
		Environment: "prod", Archived: true, ArchivePath: "s3://bucket/env:uuid:session:path.tar.gz",
	}).Error)

	keys, err := m.referencedS3Keys("prod")
	require.NoError(t, err)
	require.Contains(t, keys, "env:uuid:session:0")
	require.Contains(t, keys, "env:uuid:session:path.tar.gz")
}

func TestClassifyOrphansHonoursReferencesAndGrace(t *testing.T) {
	now := time.Now()
	objects := []S3Object{
		{Key: "b-referenced", Size: 1, LastModified: now.Add(-2 * time.Hour)},
		{Key: "a-old", Size: 2, LastModified: now.Add(-2 * time.Hour)},
		{Key: "c-new", Size: 3, LastModified: now},
	}
	referenced := map[string]struct{}{"b-referenced": {}}

	count, orphans := classifyOrphans(objects, referenced, now.Add(-time.Hour))
	require.Equal(t, 1, count)
	require.Len(t, orphans, 1)
	require.Equal(t, "a-old", orphans[0].Key)

	// Zero grace reports the new object too, still sorted.
	_, orphans = classifyOrphans(objects, referenced, time.Time{})
	require.Len(t, orphans, 2)
	require.Equal(t, []string{"a-old", "c-new"}, []string{orphans[0].Key, orphans[1].Key})
}

func TestFindOrphansReportsBothDirections(t *testing.T) {
	fake, client := newFakeS3(t)
	db := testCarvesDB(t)
	c := CreateFileCarves(db, config.CarverS3, &CarverS3{S3Config: config.S3Carver{Bucket: "carves"}, Client: client})
	carveBlocks(t, c, "one", "two", "three")
	// From when carves were kept in the database: its archive is a local file.
	require.NoError(t, db.Create(&CarvedFile{Environment: "dev", SessionID: "old", Archived: true, ArchivePath: "/carves/old.tar"}).Error)

	report, err := c.FindOrphans(context.Background(), "dev", time.Now())
	require.NoError(t, err)
	require.Equal(t, 3, report.Referenced)
	require.Equal(t, []string{}, report.Missing)
	require.Empty(t, report.Orphans)

	delete(fake.objects, "carves/dev:NODE-1:sess-1:2")
	delete(fake.objects, "carves/dev:NODE-1:sess-1:0")
	fake.objects["carves/dev:NODE-1:sess-9:0"] = []byte("x")
	fake.objects["carves/prod:NODE-2:sess-2:0"] = []byte("another environment")
	report, err = c.FindOrphans(context.Background(), "dev", time.Now())
	require.NoError(t, err)
	require.Equal(t, []string{"dev:NODE-1:sess-1:0", "dev:NODE-1:sess-1:2"}, report.Missing)
	require.Len(t, report.Orphans, 1)
	require.Equal(t, "dev:NODE-1:sess-9:0", report.Orphans[0].Key)
}

func TestReadURLAndWriteNew(t *testing.T) {
	ctx := context.Background()
	fake, client := newFakeS3(t)
	c := &CarverS3{S3Config: config.S3Carver{Bucket: "carves"}, Client: client}
	require.NoError(t, c.WriteNew(ctx, "dev:N:s:0", []byte("first")))
	require.NoError(t, c.WriteNew(ctx, "dev:N:s:0", []byte("first")))
	require.ErrorContains(t, c.WriteNew(ctx, "dev:N:s:0", []byte("second")), "different")
	require.Equal(t, "first", string(fake.objects["carves/dev:N:s:0"]))
	fake.objects["older/dev:N:s:1"] = []byte("in another bucket")

	data, err := c.ReadURL(ctx, "s3://carves/dev:N:s:0")
	require.NoError(t, err)
	require.Equal(t, "first", string(data))
	data, err = c.ReadURL(ctx, "s3://older/dev:N:s:1")
	require.NoError(t, err)
	require.Equal(t, "in another bucket", string(data))
	for _, url := range []string{"s3://carves/none", "s3://carves", "aGVsbG8="} {
		_, err = c.ReadURL(ctx, url)
		require.ErrorIs(t, err, ErrObjectNotFound, url)
	}
}
