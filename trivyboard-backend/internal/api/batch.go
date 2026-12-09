package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"trivyboard-backend/internal/service"
)

// batchImagesRequest is the optional body of POST /api/batches/images.
type batchImagesRequest struct {
	Scanners []string `json:"scanners,omitempty"`
}

// CreateImageBatch handles POST /api/batches/images: it lists all local
// Docker images and queues one scan job per image. Jobs run sequentially
// (bounded by SCAN_CONCURRENCY). Responds 201 with the batch status.
func (h *Handlers) CreateImageBatch(w http.ResponseWriter, r *http.Request) {
	var req batchImagesRequest
	if r.Body != nil {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJSONBodySize))
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeError(w, 413, "REQUEST_TOO_LARGE", "The request body exceeds the maximum allowed size.", nil)
				return
			}
			writeError(w, 400, "INVALID_JSON", "Could not read request body.", nil)
			return
		}
		if len(body) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeError(w, 400, "INVALID_JSON", "The request body is not valid JSON.", map[string]interface{}{"error": err.Error()})
				return
			}
		}
	}

	images := service.ListDockerImages(h.DockerSocket)
	if images.Source == "unavailable" {
		writeError(w, 503, "DOCKER_UNAVAILABLE", "The Docker daemon is not reachable.", nil)
		return
	}

	batch, err := h.Jobs.CreateImageBatch(images.Data, req.Scanners)
	if err != nil {
		var active *service.ErrBatchActive
		switch {
		case errors.As(err, &active):
			writeError(w, 409, "BATCH_ACTIVE", "A scan-all batch is already running.", map[string]interface{}{"batchId": active.ID})
		case errors.Is(err, service.ErrNoScannableImages):
			writeError(w, 400, "NO_IMAGES", "No scannable Docker images found.", nil)
		default:
			writeJobCreateError(w, err)
		}
		return
	}
	writeJSON(w, 201, map[string]interface{}{"batch": batch})
}

// GetActiveBatch handles GET /api/batches/active. Returns {"batch": null}
// when no batch is running, so the UI can re-attach after a page reload.
func (h *Handlers) GetActiveBatch(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]interface{}{"batch": h.Jobs.ActiveBatch()})
}

// GetBatch handles GET /api/batches/{id}.
func (h *Handlers) GetBatch(w http.ResponseWriter, r *http.Request) {
	batch := h.Jobs.GetBatch(r.PathValue("id"))
	if batch == nil {
		writeError(w, 404, "BATCH_NOT_FOUND", "Scan batch not found.", nil)
		return
	}
	writeJSON(w, 200, map[string]interface{}{"batch": batch})
}

// CancelBatch handles POST /api/batches/{id}/cancel: cancels every job of
// the batch that has not finished yet.
func (h *Handlers) CancelBatch(w http.ResponseWriter, r *http.Request) {
	if !h.Jobs.CancelBatch(r.PathValue("id")) {
		writeError(w, 404, "BATCH_NOT_FOUND", "Scan batch not found.", nil)
		return
	}
	writeJSON(w, 200, map[string]interface{}{"ok": true})
}
