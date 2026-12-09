package service

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"trivyboard-backend/internal/util"
)

// ScanBatch groups the scan jobs started by one "scan all images" request.
// Like jobs, batches live in memory only; the resulting scans are persisted
// through the regular ScanRepository.
type ScanBatch struct {
	ID        string
	CreatedAt int64
	Scanners  []string
	JobIDs    []string
	// Skipped lists images that could not be scanned (e.g. dangling images
	// without a tag or digest) together with the reason.
	Skipped []SkippedImage
}

// SkippedImage is an image left out of a batch.
type SkippedImage struct {
	Image  string `json:"image"`
	Reason string `json:"reason"`
}

// BatchStatus is the API view of a batch: the batch metadata plus a snapshot
// of every job and aggregate counters.
type BatchStatus struct {
	ID        string         `json:"id"`
	CreatedAt int64          `json:"createdAt"`
	Scanners  []string       `json:"scanners,omitempty"`
	Jobs      []ScanJob      `json:"jobs"`
	Skipped   []SkippedImage `json:"skipped"`
	Total     int            `json:"total"`
	Pending   int            `json:"pending"`
	Completed int            `json:"completed"`
	Failed    int            `json:"failed"`
	Cancelled int            `json:"cancelled"`
	// Done is true once every job reached a terminal state.
	Done bool `json:"done"`
}

// ErrBatchActive is returned when a batch is requested while another one is
// still running. Only one batch may run at a time so a double click cannot
// queue every image twice.
type ErrBatchActive struct{ ID string }

func (e *ErrBatchActive) Error() string {
	return fmt.Sprintf("batch %s is still running", e.ID)
}

// ErrNoScannableImages is returned when none of the given images has a
// reference trivy could scan.
var ErrNoScannableImages = errors.New("no scannable images found")

// ImageScanRef picks the reference used to scan an image: the first real tag,
// otherwise the first real digest. Returns "" for dangling images.
func ImageScanRef(img DockerImage) string {
	for _, t := range img.RepoTags {
		if t != "" && t != "<none>:<none>" {
			return t
		}
	}
	for _, d := range img.RepoDigests {
		if d != "" && !strings.HasPrefix(d, "<none>@") {
			return d
		}
	}
	return ""
}

// CreateImageBatch queues one image scan job per scannable image. Jobs are
// started through CreateJob, so they obey the MaxConcurrent limit and run
// one after another with the default configuration.
func (m *JobManager) CreateImageBatch(images []DockerImage, scanners []string) (*BatchStatus, error) {
	if err := ValidateScanners(scanners); err != nil {
		return nil, err
	}

	// Hold the lock across the "active?" check and registration so two
	// concurrent requests cannot both start a batch.
	m.batchMu.Lock()
	defer m.batchMu.Unlock()

	if active := m.ActiveBatch(); active != nil {
		return nil, &ErrBatchActive{ID: active.ID}
	}

	// Collect unique refs, sorted for a stable, readable order.
	seen := make(map[string]bool)
	var refs []string
	var skipped []SkippedImage
	for _, img := range images {
		ref := ImageScanRef(img)
		if ref == "" {
			name := img.ShortID
			if name == "" {
				name = img.ID
			}
			skipped = append(skipped, SkippedImage{Image: name, Reason: "dangling image without tag or digest"})
			continue
		}
		if seen[ref] {
			continue
		}
		seen[ref] = true
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	if len(refs) == 0 {
		return nil, ErrNoScannableImages
	}

	batch := &ScanBatch{
		ID:        util.GenerateScanID("batch:images"),
		CreatedAt: time.Now().UnixMilli(),
		Scanners:  NormalizeScanners(scanners),
		Skipped:   skipped,
	}
	for _, ref := range refs {
		job, err := m.CreateJob(ScanRequest{Target: TargetImage, Value: ref, Scanners: scanners})
		if err != nil {
			batch.Skipped = append(batch.Skipped, SkippedImage{Image: ref, Reason: err.Error()})
			continue
		}
		batch.JobIDs = append(batch.JobIDs, job.ID)
	}
	if len(batch.JobIDs) == 0 {
		return nil, ErrNoScannableImages
	}

	m.mu.Lock()
	m.batches[batch.ID] = batch
	m.mu.Unlock()

	slog.Info("scan batch created", "id", batch.ID, "jobs", len(batch.JobIDs), "skipped", len(batch.Skipped))
	return m.GetBatch(batch.ID), nil
}

// GetBatch returns the current status of a batch, or nil if unknown.
func (m *JobManager) GetBatch(id string) *BatchStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	batch, ok := m.batches[id]
	if !ok {
		return nil
	}
	return m.batchStatusLocked(batch)
}

// ActiveBatch returns the most recent batch that still has unfinished jobs,
// or nil if there is none.
func (m *JobManager) ActiveBatch() *BatchStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var latest *BatchStatus
	for _, batch := range m.batches {
		st := m.batchStatusLocked(batch)
		if st.Done {
			continue
		}
		if latest == nil || st.CreatedAt > latest.CreatedAt {
			latest = st
		}
	}
	return latest
}

// CancelBatch cancels every unfinished job of the batch. Returns false if the
// batch does not exist.
func (m *JobManager) CancelBatch(id string) bool {
	m.mu.RLock()
	batch, ok := m.batches[id]
	var jobIDs []string
	if ok {
		jobIDs = append(jobIDs, batch.JobIDs...)
	}
	m.mu.RUnlock()
	if !ok {
		return false
	}
	for _, jobID := range jobIDs {
		m.Cancel(jobID)
	}
	return true
}

// batchStatusLocked builds the status snapshot. Caller must hold m.mu.
func (m *JobManager) batchStatusLocked(batch *ScanBatch) *BatchStatus {
	st := &BatchStatus{
		ID:        batch.ID,
		CreatedAt: batch.CreatedAt,
		Scanners:  batch.Scanners,
		Jobs:      make([]ScanJob, 0, len(batch.JobIDs)),
		Skipped:   batch.Skipped,
		Total:     len(batch.JobIDs),
	}
	if st.Skipped == nil {
		st.Skipped = []SkippedImage{}
	}
	for _, jobID := range batch.JobIDs {
		job, ok := m.jobs[jobID]
		if !ok {
			continue
		}
		st.Jobs = append(st.Jobs, *job)
		switch job.Status {
		case StatusCompleted:
			st.Completed++
		case StatusFailed:
			st.Failed++
		case StatusCancelled:
			st.Cancelled++
		default:
			st.Pending++
		}
	}
	st.Done = st.Pending == 0
	return st
}
