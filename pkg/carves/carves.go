package carves

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/dbutil"
	"github.com/jmpsec/osctrl/pkg/events"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Support for undocumented file carving API
// https://github.com/mwielgoszewski/doorman/issues/120

const (
	// StatusQueried for queried carves that did not hit nodes yet
	StatusQueried string = "QUERIED"
	// StatusScheduled for initialized carves
	StatusScheduled string = "SCHEDULED"
	// StatusInProgress for carves that are on-going
	StatusInProgress string = "IN PROGRESS"
	// StatusCompleted for carves that finalized
	StatusCompleted string = "COMPLETED"
	// TarFileExtension to identify Tar files extension
	TarFileExtension string = ".tar"
	// ZstFileExtension to identify ZST compressed files
	ZstFileExtension string = ".zst"
)

// CarveType as abstraction of storage type for the carver
type CarverType int

var (
	// CompressionHeader to detect the usage of compressed carves (zstd header)
	// https://github.com/facebook/zstd
	CompressionHeader = []byte{0x28, 0xb5, 0x2f, 0xfd}
)

// MappedCarves to pass carves by query name / Request ID
type MappedCarves map[string][]CarvedFile

// QueriedCarve to be used to display the carves in a table
type QueriedCarve struct {
	Name    string
	Path    string
	Status  string
	Creator string
}

// CarveResult holds metadata related to a carve
type CarveResult struct {
	Size int64
	File string
}

// Carves to handle file carves from nodes
type Carves struct {
	DB *gorm.DB
	// ReadDB is the optional read-replica connection; nil means none.
	ReadDB *gorm.DB
	S3     *CarverS3
	Carver string
	Events events.Publisher
}

// Replica returns a manager that reads from the read replica, or c itself when
// none is configured. Use it only for reads that tolerate replication lag.
func (c *Carves) Replica() *Carves {
	if c.ReadDB == nil {
		return c
	}
	return &Carves{DB: c.ReadDB, Carver: c.Carver}
}

// CreateFileCarves to initialize the carves struct and tables
func CreateFileCarves(backend *gorm.DB, carverType string, s3 *CarverS3) *Carves {
	c := &Carves{DB: backend, Carver: carverType, S3: s3}
	if err := Migrate(backend); err != nil {
		log.Fatal().Msgf("Failed to AutoMigrate carve tables: %v", err)
	}
	return c
}

// CreateFileCarvesFromConfig validates the carver configuration, initializes
// the S3 carver when configured and creates the carves manager. A nil section
// means the default database carver.
func CreateFileCarvesFromConfig(backend *gorm.DB, cfg *config.YAMLConfigurationCarver) (*Carves, error) {
	if cfg == nil {
		return CreateFileCarves(backend, config.CarverDB, nil), nil
	}
	if err := config.ValidateCarverType(cfg.Type); err != nil {
		return nil, err
	}
	carverS3, err := S3FromConfig(cfg)
	if err != nil {
		return nil, err
	}
	return CreateFileCarves(backend, cfg.Type, carverS3), nil
}

// S3FromConfig validates the S3 carver configuration and creates its client. It
// returns nil for another carver.
func S3FromConfig(cfg *config.YAMLConfigurationCarver) (*CarverS3, error) {
	if cfg.Type != config.CarverS3 {
		return nil, nil
	}
	s3Cfg := config.S3Carver{}
	if cfg.S3 != nil {
		s3Cfg = *cfg.S3
	}
	switch {
	case s3Cfg.Bucket == "":
		return nil, fmt.Errorf("carver type s3 requires carver.s3.bucket (--carver-s3-bucket)")
	case s3Cfg.Region == "":
		return nil, fmt.Errorf("carver type s3 requires carver.s3.region (--carver-s3-region)")
	case (s3Cfg.AccessKey == "") != (s3Cfg.SecretAccessKey == ""):
		return nil, fmt.Errorf("carver type s3 requires both carver.s3.accessKey and secretAccessKey, or neither to use the default AWS credential chain")
	}
	carverS3, err := CreateCarverS3(s3Cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize s3 carver - %w", err)
	}
	return carverS3, nil
}

// CreateCarve to create a new carved file for a node
func (c *Carves) CreateCarve(carve CarvedFile) error {
	return c.DB.Create(&carve).Error // can be nil or err
}

// InitCarve initializes the one scheduled carve that the requesting node owns:
// matched by carve_id and request_id, scoped to the node and its environment,
// and only while still scheduled. A request_id alone is shared by every node
// the carve query targeted, so it must never select the row by itself.
func (c *Carves) InitCarve(req types.CarveInitRequest, sessionid string, nodeID, envID uint) error {
	res := c.DB.Model(&CarvedFile{}).
		Where("carve_id = ? AND request_id = ? AND node_id = ? AND environment_id = ? AND status = ?",
			req.CarveID, req.RequestID, nodeID, envID, StatusScheduled).
		Updates(map[string]interface{}{
			"carve_size":   req.CarveSize,
			"total_blocks": req.BlockCount,
			"block_size":   req.BlockSize,
			"session_id":   sessionid,
			"status":       StatusInProgress,
			"carver":       c.Carver,
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return fmt.Errorf("no scheduled carve %s for request %s on this node", req.CarveID, req.RequestID)
	}
	return nil
}

// GetCarve to verify a session belong to a carve
func (c *Carves) GetCheckCarve(sessionid, requestid string) (CarvedFile, error) {
	carve, err := c.GetBySession(sessionid)
	if err != nil {
		return carve, fmt.Errorf("GetBySession %w", err)
	}
	if carve.RequestID != strings.TrimSpace(requestid) {
		return CarvedFile{}, fmt.Errorf("RequestID does not match carve %s != %s", carve.RequestID, requestid)
	}
	return carve, nil
}

// InitiateBlock to initiate a block based on the configured carver
func (c *Carves) InitiateBlock(env, uuid, requestid, sessionid, data string, blockid int, envid uint) CarvedBlock {
	var cData string
	if c.Carver != config.CarverS3 || c.S3 == nil {
		cData = data
	} else {
		cData = GenerateS3Data(c.S3.S3Config.Bucket, env, uuid, sessionid, blockid)
	}
	res := CarvedBlock{
		RequestID:     requestid,
		SessionID:     sessionid,
		Environment:   env,
		BlockID:       blockid,
		Size:          len(data),
		Data:          cData,
		Carver:        c.Carver,
		EnvironmentID: envid,
	}
	return res
}

// CreateBlock to create a new block for a carve
func (c *Carves) CreateBlock(block CarvedBlock, uuid, data string) error {
	switch c.Carver {
	case config.CarverDB:
		return c.DB.Create(&block).Error // can be nil or err
	case config.CarverS3:
		if c.S3 != nil {
			// Upload first: the row is what marks the block as received.
			if err := c.S3.Upload(block, uuid, data); err != nil {
				return err
			}
			return c.DB.Create(&block).Error
		}
		return fmt.Errorf("s3 carver not initialized")
	}
	return fmt.Errorf("unknown carver") // can be nil or err
}

// Delete to delete a carve by id
func (c *Carves) Delete(carveid string) error {
	carve, err := c.GetByCarve(carveid)
	if err != nil {
		return fmt.Errorf("getCarveByID %w", err)
	}
	if err := c.DB.Unscoped().Delete(&carve).Error; err != nil {
		return fmt.Errorf("Delete %w", err)
	}
	return nil
}

// DeleteBlocks to delete all blocks by session id
func (c *Carves) DeleteBlocks(sessionid string) error {
	blocks, err := c.GetBlocks(sessionid)
	if err != nil {
		return fmt.Errorf("getBlocksBySessionID %w", err)
	}
	for _, b := range blocks {
		if err := c.DB.Unscoped().Delete(&b).Error; err != nil {
			return fmt.Errorf("Delete %w", err)
		}
	}
	return nil
}

// GetByCarve to get a carve by carve id
func (c *Carves) GetByCarve(carveid string) (CarvedFile, error) {
	var carve CarvedFile
	if err := c.DB.Where("carve_id = ?", carveid).Find(&carve).Error; err != nil {
		return carve, err
	}
	return carve, nil
}

// GetBySession to get a carve by session_id
func (c *Carves) GetBySession(sessionid string) (CarvedFile, error) {
	var carve CarvedFile
	// Scheduled carves have no session yet; an empty session_id would
	// otherwise select one of them and skip the init capability.
	if sessionid == "" {
		return carve, errors.New("empty session_id")
	}
	if err := c.DB.Where("session_id = ?", sessionid).First(&carve).Error; err != nil {
		return carve, err
	}
	return carve, nil
}

// GetBlocks to get a carve by session_id and ordered by block_id
func (c *Carves) GetBlocks(sessionid string) ([]CarvedBlock, error) {
	var blocks []CarvedBlock
	if err := c.DB.Where("session_id = ?", sessionid).Order("block_id, id").Find(&blocks).Error; err != nil {
		return blocks, err
	}
	// Keep the first copy of each block: rows stored before duplicate
	// blocks were rejected must not be written twice into the file.
	out := blocks[:0]
	for i, b := range blocks {
		if i == 0 || b.BlockID != blocks[i-1].BlockID {
			out = append(out, b)
		}
	}
	return out, nil
}

// AllCompleted reports whether every node answered the carve and every file it
// asked for arrived. A node can answer with several files, or with none.
func AllCompleted(query queries.DistributedQuery, files []CarvedFile) bool {
	for _, file := range files {
		if file.Status != StatusCompleted {
			return false
		}
	}
	return query.Expected > 0 && query.Executions+query.Errors >= query.Expected
}

// GetByQuery to get a carve by query name
func (c *Carves) GetByQuery(name string, env uint) ([]CarvedFile, error) {
	var carves []CarvedFile
	if err := c.DB.Where("query_name = ? AND environment_id = ?", name, env).Find(&carves).Error; err != nil {
		return carves, err
	}
	return carves, nil
}

// GetByEnv to get carves by environment
func (c *Carves) GetByEnv(env uint) ([]CarvedFile, error) {
	var carves []CarvedFile
	if err := c.DB.Where("environment_id = ?", env).Find(&carves).Error; err != nil {
		return carves, err
	}
	return carves, nil
}

// GetNodeCarves to get all the carves for a given node
func (c *Carves) GetNodeCarves(uuid string) ([]CarvedFile, error) {
	var carves []CarvedFile
	if err := c.DB.Where("uuid = ?", uuid).Find(&carves).Error; err != nil {
		return carves, err
	}
	return carves, nil
}

// GetNodeCarveTimestamps returns CreatedAt of every CarvedFile row from this
// node since the cutoff. Used by the per-node activity heatmap so it can
// bucket without dragging the full carve metadata.
func (c *Carves) GetNodeCarveTimestamps(uuid string, since time.Time) ([]time.Time, error) {
	var ts []time.Time
	err := c.DB.Model(&CarvedFile{}).
		Where("uuid = ? AND created_at >= ?", uuid, since).
		Pluck("created_at", &ts).Error
	return ts, err
}

// GetNodeCarveBucketed returns per-bucket row counts for carved_files
// rows produced by `uuid`. Same bucketing semantics as the logging-package
// variants — see pkg/dbutil.BucketExpr.
func (c *Carves) GetNodeCarveBucketed(uuid string, since time.Time, bucketSeconds int) ([]dbutil.BucketedRow, error) {
	expr := dbutil.BucketExpr(c.DB, "created_at", bucketSeconds)
	var rows []dbutil.BucketedRow
	err := c.DB.Model(&CarvedFile{}).
		Select(expr+" AS bucket_start, COUNT(*) AS cnt").
		Where("uuid = ? AND created_at >= ?", uuid, since).
		Group("bucket_start").
		Scan(&rows).Error
	return rows, err
}

// ChangeStatus to change the status of a carve
func (c *Carves) ChangeStatus(status, sessionid string) error {
	carve, err := c.GetBySession(sessionid)
	if err != nil {
		return fmt.Errorf("getCarveBySessionID %w", err)
	}
	if err := c.DB.Model(&carve).Update("status", status).Error; err != nil {
		return fmt.Errorf("update %w", err)
	}
	if status == StatusCompleted {
		if err := c.DB.Model(&carve).Update("completed_at", time.Now()).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	c.notifyChange(carve)
	return nil
}

// StoreBlock validates one block against its in-progress carve and persists
// it. A block already stored for the session is acknowledged without storing
// it again, so a retried upload is idempotent.
func (c *Carves) StoreBlock(carve CarvedFile, env, uuid string, req types.CarveBlockRequest) error {
	if carve.Status != StatusInProgress {
		return fmt.Errorf("%w: carve %s is %s", ErrBlockRejected, carve.SessionID, carve.Status)
	}
	if req.BlockID < 0 || req.BlockID >= carve.TotalBlocks {
		return fmt.Errorf("%w: block %d outside 0..%d", ErrBlockRejected, req.BlockID, carve.TotalBlocks-1)
	}
	decoded, err := base64.StdEncoding.DecodeString(req.Data)
	if err != nil {
		return fmt.Errorf("%w: block %d is not base64: %w", ErrBlockRejected, req.BlockID, err)
	}
	if len(decoded) > carve.BlockSize {
		return fmt.Errorf("%w: block %d is %d bytes, block size is %d", ErrBlockRejected, req.BlockID, len(decoded), carve.BlockSize)
	}
	var stored int64
	if err := c.DB.Model(&CarvedBlock{}).Where("session_id = ? AND block_id = ?", carve.SessionID, req.BlockID).Count(&stored).Error; err != nil {
		return err
	}
	if stored > 0 {
		return nil
	}
	// ponytail: two concurrent copies of one block can both pass the check;
	// GetBlocks and the distinct count ignore the extra row. A unique
	// (session_id, block_id) index would close it but fails to build on
	// tables that already hold duplicates.
	return c.CreateBlock(c.InitiateBlock(env, uuid, req.RequestID, carve.SessionID, req.Data, req.BlockID, carve.EnvironmentID), uuid, req.Data)
}

// ErrBlockRejected means a carve block failed validation; the caller must
// not acknowledge it.
var ErrBlockRejected = errors.New("carve block rejected")

// distinctBlocks counts the distinct blocks stored for a session.
func distinctBlocks(sessionid string) clause.Expr {
	return gorm.Expr("(SELECT COUNT(DISTINCT block_id) FROM carved_blocks WHERE session_id = ? AND deleted_at IS NULL)", sessionid)
}

// CompleteBlock refreshes the carve's completed_blocks from the distinct
// blocks stored, rather than incrementing it: concurrent workers and
// duplicate blocks cannot skew it.
func (c *Carves) CompleteBlock(sessionid string) error {
	carve, err := c.GetBySession(sessionid)
	if err != nil {
		return fmt.Errorf("getCarveBySessionID %w", err)
	}
	if err := c.DB.Model(&carve).Update("completed_blocks", distinctBlocks(sessionid)).Error; err != nil {
		return fmt.Errorf("update %w", err)
	}
	c.notifyChange(carve)
	return nil
}

// ClaimCompletion marks an in-progress carve completed once every declared
// block is stored. It reports true to exactly one caller, which then owns
// finalization (archive, query sync, events).
func (c *Carves) ClaimCompletion(sessionid string) (bool, error) {
	res := c.DB.Model(&CarvedFile{}).
		Where("session_id = ? AND status = ? AND total_blocks = ?", sessionid, StatusInProgress, distinctBlocks(sessionid)).
		Updates(map[string]interface{}{"status": StatusCompleted, "completed_at": time.Now(), "completed_blocks": gorm.Expr("total_blocks")})
	if res.Error != nil {
		return false, res.Error
	}
	if res.RowsAffected == 0 {
		return false, nil
	}
	if carve, err := c.GetBySession(sessionid); err == nil {
		c.notifyChange(carve)
	}
	return true, nil
}

// ArchiveCarve to mark one carve as archived and set the received file
func (c *Carves) ArchiveCarve(sessionid, archive string) error {
	carve, err := c.GetBySession(sessionid)
	if err != nil {
		return fmt.Errorf("getCarveBySessionID %w", err)
	}
	toUpdate := map[string]interface{}{
		"archived":     true,
		"archive_path": archive,
	}
	if err := c.DB.Model(&carve).Updates(toUpdate).Error; err != nil {
		return fmt.Errorf("update %w", err)
	}
	return nil
}

// Archive to convert finalize a completed carve and create a file ready to download
func (c *Carves) Archive(sessionid, destPath string) (*CarveResult, error) {
	// Get carve
	carve, err := c.GetBySession(sessionid)
	if err != nil {
		return nil, fmt.Errorf("error getting carve - %w", err)
	}
	if carve.Archived {
		return &CarveResult{
			Size: int64(carve.CarveSize),
			File: carve.ArchivePath,
		}, nil
	}
	// Get all blocks
	blocks, err := c.GetBlocks(carve.SessionID)
	if err != nil {
		return nil, fmt.Errorf("error getting blocks - %w", err)
	}
	switch c.Carver {
	case config.CarverDB:
		return c.ArchiveLocal(destPath, carve, blocks)
	case config.CarverS3:
		if c.S3 == nil {
			return nil, fmt.Errorf("s3 carver not initialized")
		}
		return c.S3.Archive(carve, blocks)
	}
	return nil, fmt.Errorf("unknown carver - %s", c.Carver)
}

// Archive to convert finalize a completed carve and create a file ready to download
func (c *Carves) ArchiveLocal(destPath string, carve CarvedFile, blocks []CarvedBlock) (*CarveResult, error) {
	if len(blocks) == 0 {
		return nil, fmt.Errorf("can not archive 0 blocks for %s", destPath)
	}
	res := &CarveResult{
		File: destPath,
	}
	// Make sure last character is a slash
	if destPath[len(destPath)-1:] != "/" {
		res.File += "/"
	}
	res.File += GenerateArchiveName(carve)
	// If file already exists, no need to re-generate it from blocks
	_f, err := os.Stat(res.File)
	if err == nil {
		res.Size = _f.Size()
		return res, nil
	}
	// Also check for compressed
	_f, err = os.Stat(res.File + ZstFileExtension)
	if err == nil {
		res.Size = _f.Size()
		return res, nil
	}
	// Check if data is compressed
	zstd, err := CheckCompressionBlock(blocks[0])
	if err != nil {
		return res, fmt.Errorf("compression check - %w", err)
	}
	if zstd {
		res.File += ZstFileExtension
	}
	f, err := os.OpenFile(res.File, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return res, fmt.Errorf("file creation - %w", err)
	}
	defer f.Close()
	// Iterate through blocks and write decoded content to file
	for _, b := range blocks {
		toFile, err := base64.StdEncoding.DecodeString(b.Data)
		if err != nil {
			return res, fmt.Errorf("decoding data - %w", err)
		}
		if _, err := f.Write(toFile); err != nil {
			return res, fmt.Errorf("writing to file - %w", err)
		}
		res.Size += int64(len(toFile))
	}
	return res, nil
}

func (c *Carves) notifyChange(carve CarvedFile) {
	if c.Events != nil {
		c.Events.Publish(events.Hint{EnvironmentID: carve.EnvironmentID, Topic: events.Carves, Name: carve.QueryName, Change: events.ChangeFiles})
	}
}
