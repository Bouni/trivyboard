package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// slowTrivy writes a fake trivy binary that sleeps and then fails, so jobs
// stay "running" long enough to observe queueing.
func slowTrivy(t *testing.T, sleep string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trivy")
	script := "#!/bin/sh\nsleep " + sleep + "\nexit 1\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func newLimitedJobManager(t *testing.T, maxConcurrent int, trivyBin string) *JobManager {
	t.Helper()
	store := NewScanStore(time.Hour, time.Minute)
	t.Cleanup(store.Close)
	return NewJobManager(JobManagerOptions{
		Store:         store,
		TrivyOpts:     ScanRunnerOptions{TrivyBin: trivyBin, CacheDir: t.TempDir(), ScanTimeout: 10 * time.Second},
		MaxConcurrent: maxConcurrent,
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestMaxConcurrentQueuesExtraJobs(t *testing.T) {
	jm := newLimitedJobManager(t, 1, slowTrivy(t, "2"))
	first, err := jm.CreateJob(ScanRequest{Target: TargetImage, Value: "alpine:1"})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first job running", func() bool { return jm.GetJob(first.ID).Status == StatusRunning })

	second, err := jm.CreateJob(ScanRequest{Target: TargetImage, Value: "alpine:2"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if st := jm.GetJob(second.ID).Status; st != StatusQueued {
		t.Fatalf("second job should wait in queue, got %q", st)
	}

	// Cancelling a queued job must end it without ever running trivy.
	if !jm.Cancel(second.ID) {
		t.Fatal("cancel of queued job not accepted")
	}
	waitFor(t, "queued job cancelled", func() bool { return jm.GetJob(second.ID).Status == StatusCancelled })
	if jm.GetJob(second.ID).StartedAt != nil {
		t.Error("cancelled queued job should never have started")
	}
	jm.Cancel(first.ID)
}

func TestImageScanRef(t *testing.T) {
	cases := []struct {
		img  DockerImage
		want string
	}{
		{DockerImage{RepoTags: []string{"nginx:1.27"}, RepoDigests: []string{"nginx@sha256:abc"}}, "nginx:1.27"},
		{DockerImage{RepoTags: []string{"<none>:<none>"}, RepoDigests: []string{"nginx@sha256:abc"}}, "nginx@sha256:abc"},
		{DockerImage{RepoTags: []string{"<none>:<none>"}, RepoDigests: []string{"<none>@<none>"}}, ""},
		{DockerImage{}, ""},
	}
	for _, c := range cases {
		if got := ImageScanRef(c.img); got != c.want {
			t.Errorf("ImageScanRef(%+v) = %q, want %q", c.img, got, c.want)
		}
	}
}

func TestCreateImageBatch(t *testing.T) {
	jm := newLimitedJobManager(t, 1, slowTrivy(t, "2"))
	images := []DockerImage{
		{ID: "sha256:1", RepoTags: []string{"b:latest"}},
		{ID: "sha256:2", RepoTags: []string{"a:latest", "a:1.0"}},
		{ID: "sha256:3", RepoTags: []string{"b:latest"}}, // duplicate ref
		{ID: "sha256:4", ShortID: "deadbeef", RepoTags: []string{"<none>:<none>"}},
	}
	batch, err := jm.CreateImageBatch(images, []string{"vuln"})
	if err != nil {
		t.Fatal(err)
	}
	if batch.Total != 2 {
		t.Fatalf("expected 2 jobs (deduped), got %d", batch.Total)
	}
	if batch.Jobs[0].Value != "a:latest" || batch.Jobs[1].Value != "b:latest" {
		t.Errorf("unexpected job order/values: %q, %q", batch.Jobs[0].Value, batch.Jobs[1].Value)
	}
	if len(batch.Skipped) != 1 || batch.Skipped[0].Image != "deadbeef" {
		t.Errorf("expected dangling image to be skipped, got %+v", batch.Skipped)
	}

	// A second batch while the first runs is refused.
	_, err = jm.CreateImageBatch(images, nil)
	var active *ErrBatchActive
	if !errors.As(err, &active) || active.ID != batch.ID {
		t.Fatalf("expected ErrBatchActive for %s, got %v", batch.ID, err)
	}
	if got := jm.ActiveBatch(); got == nil || got.ID != batch.ID {
		t.Fatalf("ActiveBatch() = %v, want %s", got, batch.ID)
	}

	// Cancelling finishes the batch and frees the slot for a new one.
	if !jm.CancelBatch(batch.ID) {
		t.Fatal("CancelBatch returned false")
	}
	waitFor(t, "batch done", func() bool { return jm.GetBatch(batch.ID).Done })
	if st := jm.GetBatch(batch.ID); st.Cancelled != 2 {
		t.Errorf("expected 2 cancelled jobs, got %+v", st)
	}
	if jm.ActiveBatch() != nil {
		t.Error("no batch should be active after cancel")
	}
}

func TestCreateImageBatchRejectsEmptyAndBadScanner(t *testing.T) {
	jm := newLimitedJobManager(t, 1, "/bin/true")
	if _, err := jm.CreateImageBatch([]DockerImage{{RepoTags: []string{"<none>:<none>"}}}, nil); !errors.Is(err, ErrNoScannableImages) {
		t.Errorf("expected ErrNoScannableImages, got %v", err)
	}
	if _, err := jm.CreateImageBatch([]DockerImage{{RepoTags: []string{"a:1"}}}, []string{"evil"}); err == nil {
		t.Error("expected invalid scanner error")
	}
	if jm.GetBatch("nope") != nil || jm.CancelBatch("nope") {
		t.Error("unknown batch should not be found")
	}
}
