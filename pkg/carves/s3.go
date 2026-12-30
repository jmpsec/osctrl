package carves

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	osctrl_config "github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/rs/zerolog/log"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	awsTypes "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const (
	// MaxUploadRetries to define how many times retry to upload
	MaxUploadRetries = 3
	// MinPartSize is the smallest part S3 accepts in a multipart upload, except
	// for the last one
	MinPartSize = 5 * 1024 * 1024
	// DownloadLinkExpiration in minutes to expire download links
	DownloadLinkExpiration = 5
)

// CarverS3 will be used to carve files using S3 as destination
type CarverS3 struct {
	S3Config  osctrl_config.S3Carver
	AWSConfig aws.Config
	Client    *s3.Client
	Enabled   bool
	Debug     bool
}

// CreateCarverS3 to initialize the carver
func CreateCarverS3(s3Config osctrl_config.S3Carver) (*CarverS3, error) {
	opts := []func(*config.LoadOptions) error{config.WithRegion(s3Config.Region)}
	// Static keys are optional; without them the default chain (env, shared
	// files, instance or task role) is used.
	if s3Config.AccessKey != "" {
		creds := credentials.NewStaticCredentialsProvider(s3Config.AccessKey, s3Config.SecretAccessKey, "")
		opts = append(opts, config.WithCredentialsProvider(creds))
	}
	cfg, err := config.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, err
	}
	client := s3.NewFromConfig(cfg)
	l := &CarverS3{
		S3Config:  s3Config,
		AWSConfig: cfg,
		Client:    client,
		Enabled:   true,
		Debug:     true,
	}
	return l, nil
}

// Settings - Function to prepare settings for the logger
func (carveS3 *CarverS3) Settings(mgr *settings.Settings) {
	log.Info().Msg("No s3 logging settings")
}

// Upload - Function that sends data from carves to S3
func (carveS3 *CarverS3) Upload(block CarvedBlock, uuid, data string) error {
	ctx := context.Background()
	if carveS3.Debug {
		log.Debug().Msgf("Sending %d bytes to S3 for %s - %s", block.Size, block.Environment, uuid)
	}
	// Decode before upload
	toUpload, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return fmt.Errorf("error decoding data - %w", err)
	}
	ptrContentLength := int64(len(toUpload))
	uploadOutput, err := carveS3.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(carveS3.S3Config.Bucket),
		Key:           aws.String(GenerateS3Key(block.Environment, uuid, block.SessionID, block.BlockID)),
		Body:          bytes.NewReader(toUpload),
		ContentLength: &ptrContentLength,
		ContentType:   aws.String(http.DetectContentType(toUpload)),
	})
	if err != nil {
		return fmt.Errorf("error sending data to s3 - %w", err)
	}
	if carveS3.Debug {
		log.Debug().Msgf("S3 Upload %+v", uploadOutput)
	}
	return nil
}

// Archive - Function to convert finalize a completed carve and create a file ready to download
func (carveS3 *CarverS3) Archive(carve CarvedFile, blocks []CarvedBlock) (*CarveResult, error) {
	if len(blocks) == 0 {
		return nil, fmt.Errorf("can not archive 0 blocks for session %s", carve.SessionID)
	}
	ctx := context.Background()
	res := &CarveResult{
		Size: int64(carve.CarveSize),
		File: GenerateS3Archive(carveS3.S3Config.Bucket, carve.Environment, carve.UUID, carve.SessionID, carve.Path),
	}
	// S3 joins the blocks by itself when they are big enough to be parts.
	// Smaller ones are read back and uploaded again as bigger parts.
	join := carveS3.uploadParts
	create := &s3.CreateMultipartUploadInput{
		Bucket:            &carveS3.S3Config.Bucket,
		Key:               aws.String(GenerateS3File(carve.Environment, carve.UUID, carve.SessionID, carve.Path)),
		ChecksumAlgorithm: awsTypes.ChecksumAlgorithmCrc32,
	}
	if carve.BlockSize >= MinPartSize || len(blocks) == 1 {
		join = carveS3.copyParts
		create.ChecksumAlgorithm = ""
	}
	upload, err := carveS3.Client.CreateMultipartUpload(ctx, create)
	if err != nil {
		return nil, fmt.Errorf("CreateMultipartUpload - %w", err)
	}
	if aws.ToString(upload.UploadId) == "" {
		return nil, fmt.Errorf("empty UploadId")
	}
	parts, err := join(ctx, blocks, *create.Key, upload.UploadId)
	if err == nil {
		_, err = carveS3.Client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:          create.Bucket,
			Key:             create.Key,
			UploadId:        upload.UploadId,
			MultipartUpload: &awsTypes.CompletedMultipartUpload{Parts: parts},
		})
	}
	if err != nil {
		// S3 keeps, and charges for, the parts of an upload that is not aborted.
		if _, aerr := carveS3.Client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket: create.Bucket, Key: create.Key, UploadId: upload.UploadId,
		}); aerr != nil {
			log.Err(aerr).Msgf("error aborting multipart upload of %s", res.File)
		}
		return nil, fmt.Errorf("error joining blocks - %w", err)
	}
	if carveS3.Debug {
		log.Debug().Msgf("S3 Archived %s [%d bytes]", res.File, res.Size)
	}
	return res, nil
}

// copyParts makes one part of each block, without downloading them.
func (carveS3 *CarverS3) copyParts(ctx context.Context, blocks []CarvedBlock, destKey string, uploadID *string) ([]awsTypes.CompletedPart, error) {
	var parts []awsTypes.CompletedPart
	for _, b := range blocks {
		if b.BlockID < 0 || b.BlockID > 9998 {
			return nil, fmt.Errorf("block_id %d out of valid range [0, 9998]", b.BlockID)
		}
		number := aws.Int32(int32(b.BlockID + 1))
		key := S3URLtoKey(b.Data, carveS3.S3Config.Bucket)
		output, err := carveS3.Client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
			Bucket:     &carveS3.S3Config.Bucket,
			CopySource: aws.String(url.QueryEscape(carveS3.S3Config.Bucket + "/" + key)),
			PartNumber: number,
			Key:        aws.String(destKey),
			UploadId:   uploadID,
		})
		if err != nil {
			return nil, fmt.Errorf("UploadPartCopy - %s - %w", key, err)
		}
		parts = append(parts, awsTypes.CompletedPart{ETag: output.CopyPartResult.ETag, PartNumber: number})
	}
	return parts, nil
}

// uploadParts reads the blocks in order and uploads them as parts of at least
// MinPartSize. It holds one part in memory.
// ponytail: one part at a time; upload several at once if big carves take too long.
func (carveS3 *CarverS3) uploadParts(ctx context.Context, blocks []CarvedBlock, destKey string, uploadID *string) ([]awsTypes.CompletedPart, error) {
	var parts []awsTypes.CompletedPart
	var part bytes.Buffer
	for i, b := range blocks {
		data, err := carveS3.ReadURL(ctx, b.Data)
		if err != nil {
			return nil, err
		}
		part.Write(data)
		if part.Len() < MinPartSize && i < len(blocks)-1 {
			continue
		}
		number := aws.Int32(int32(len(parts) + 1))
		output, err := carveS3.Client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:            &carveS3.S3Config.Bucket,
			Key:               aws.String(destKey),
			UploadId:          uploadID,
			PartNumber:        number,
			Body:              bytes.NewReader(part.Bytes()),
			ChecksumAlgorithm: awsTypes.ChecksumAlgorithmCrc32,
		})
		if err != nil {
			return nil, fmt.Errorf("UploadPart %d - %w", *number, err)
		}
		parts = append(parts, awsTypes.CompletedPart{ETag: output.ETag, ChecksumCRC32: output.ChecksumCRC32, PartNumber: number})
		part.Reset()
	}
	return parts, nil
}

// ListObjects lists every object under prefix with its size and timestamp.
// The orphan scan uses it to compare storage against carve metadata.
func (carveS3 *CarverS3) ListObjects(ctx context.Context, prefix string) ([]S3Object, error) {
	paginator := s3.NewListObjectsV2Paginator(carveS3.Client, &s3.ListObjectsV2Input{
		Bucket: aws.String(carveS3.S3Config.Bucket),
		Prefix: aws.String(prefix),
	})
	var out []S3Object
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, object := range page.Contents {
			key := aws.ToString(object.Key)
			if key == "" {
				continue
			}
			item := S3Object{Key: key, Size: aws.ToInt64(object.Size)}
			if object.LastModified != nil {
				item.LastModified = *object.LastModified
			}
			out = append(out, item)
		}
	}
	return out, nil
}

// DeleteKey removes one object from the carve bucket. Retention uses it to
// delete block and archive objects before their metadata rows are removed.
func (carveS3 *CarverS3) DeleteKey(key string) error {
	if key == "" {
		return nil
	}
	_, err := carveS3.Client.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: aws.String(carveS3.S3Config.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("delete s3 object %s - %w", key, err)
	}
	return nil
}

// ErrObjectNotFound is returned by ReadURL when nothing is stored at the URL.
var ErrObjectNotFound = errors.New("object not found in s3")

// ReadURL returns the content of an s3:// URL from a carve row.
func (carveS3 *CarverS3) ReadURL(ctx context.Context, s3url string) ([]byte, error) {
	bucket, key, ok := SplitS3URL(s3url)
	if !ok {
		return nil, fmt.Errorf("%w: %q is not an s3 url", ErrObjectNotFound, s3url)
	}
	output, err := carveS3.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if err != nil {
		var missing *awsTypes.NoSuchKey
		if errors.As(err, &missing) {
			return nil, fmt.Errorf("%w: %s", ErrObjectNotFound, s3url)
		}
		return nil, fmt.Errorf("read %s - %w", s3url, err)
	}
	defer output.Body.Close()
	data, err := io.ReadAll(output.Body)
	if err != nil {
		return nil, fmt.Errorf("read %s - %w", s3url, err)
	}
	return data, nil
}

// WriteNew stores data at key in the carve bucket. It never replaces an object:
// one with the same data is fine, and a different one is an error.
func (carveS3 *CarverS3) WriteNew(ctx context.Context, key string, data []byte) error {
	_, err := carveS3.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(carveS3.S3Config.Bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String(http.DetectContentType(data)),
		IfNoneMatch: aws.String("*"),
	})
	var refused interface{ ErrorCode() string }
	if errors.As(err, &refused) && refused.ErrorCode() == "PreconditionFailed" {
		s3url := fmt.Sprintf(S3URL, carveS3.S3Config.Bucket, key)
		stored, err := carveS3.ReadURL(ctx, s3url)
		if err != nil {
			return err
		}
		if !bytes.Equal(stored, data) {
			return fmt.Errorf("%s already exists and is different", s3url)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("write %s to s3 - %w", key, err)
	}
	return nil
}

// Download - Function to download an archived carve from s3
func (carveS3 *CarverS3) Download(carve CarvedFile) (io.WriterAt, error) {
	ctx := context.Background()
	if carveS3.Debug {
		log.Debug().Msgf("Downloading %s from S3", carve.ArchivePath)
	}
	output, err := carveS3.Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(carveS3.S3Config.Bucket),
		Key:    aws.String(S3URLtoKey(carve.ArchivePath, carveS3.S3Config.Bucket)),
	})
	if err != nil {
		return nil, fmt.Errorf("Download - %w", err)
	}
	defer output.Body.Close()

	data, err := io.ReadAll(output.Body)
	if err != nil {
		return nil, fmt.Errorf("Download - reading object body - %w", err)
	}
	fileReader := newBytesWriterAt(len(data))
	if _, err := fileReader.WriteAt(data, 0); err != nil {
		return nil, fmt.Errorf("Download - buffering object body - %w", err)
	}
	if carveS3.Debug {
		log.Debug().Msgf("S3 Downloaded %s [%d bytes]", carve.ArchivePath, len(data))
	}
	return fileReader, nil
}

// GetDownloadLink - Function to generate a pre-signed link to download directly from s3
func (carveS3 *CarverS3) GetDownloadLink(carve CarvedFile) (string, error) {
	ctx := context.Background()
	if carveS3.Debug {
		log.Debug().Msgf("Downloading link %s from S3", carve.ArchivePath)
	}
	preClient := s3.NewPresignClient(carveS3.Client)
	lnk, err := preClient.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(carveS3.S3Config.Bucket),
		Key:    aws.String(S3URLtoKey(carve.ArchivePath, carveS3.S3Config.Bucket)),
	}, s3.WithPresignExpires(DownloadLinkExpiration*time.Minute))
	if err != nil {
		return "", fmt.Errorf("PresignGetObject - %w", err)
	}
	return lnk.URL, nil
}

type bytesWriterAt struct {
	data []byte
}

func newBytesWriterAt(size int) *bytesWriterAt {
	return &bytesWriterAt{data: make([]byte, size)}
}

func (b *bytesWriterAt) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset")
	}
	start := int(off)
	end := start + len(p)
	if end > len(b.data) {
		return 0, fmt.Errorf("write exceeds buffer size")
	}
	copy(b.data[start:end], p)
	return len(p), nil
}
