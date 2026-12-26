package v1

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/http/api"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
)

// refreshAfter is the number of seconds until Harbor asks again. Harbor reads
// it as an 8-bit integer, so it must not exceed 127.
const refreshAfter = "5"

func (h *handler) getScanReport(res http.ResponseWriter, req *http.Request) {
	key, invalid := scanJobKey(req)
	if invalid != nil {
		h.WriteJSONError(res, *invalid)
		return
	}
	log := slog.With(slog.String("scan_job", key.String()))
	fail := func(code int, message string) {
		h.WriteJSONError(res, harbor.Error{HTTPCode: code, Message: message})
	}

	scanJob, err := h.Store.Get(req.Context(), key)
	if err != nil {
		log.Error("Error while getting scan job", slog.String("err", err.Error()))
		fail(http.StatusInternalServerError, "cannot read the scan job")
		return
	}
	if scanJob == nil {
		fail(http.StatusNotFound, fmt.Sprintf("cannot find scan job %q with this report type", key.ID))
		return
	}

	switch scanJob.Status {
	case job.Queued, job.Pending:
		res.Header().Set("Location", req.URL.RequestURI())
		res.Header().Set("Refresh-After", refreshAfter)
		res.WriteHeader(http.StatusFound)
	case job.Failed:
		log.Warn("Scan job failed", slog.String("err", scanJob.Error))
		fail(http.StatusInternalServerError, scanJob.Error)
	case job.Finished:
		// The store returns an empty report when it has none. Harbor would show
		// that as an artifact without vulnerabilities.
		if scanJob.Report.GeneratedAt.IsZero() {
			log.Error("Finished scan job has no report")
			fail(http.StatusInternalServerError, "the report of the finished scan job is missing, scan again")
			return
		}
		h.WriteJSON(res, scanJob.Report, key.MIMEType, http.StatusOK)
	default:
		log.Error("Unexpected scan job status", slog.Int("status", int(scanJob.Status)))
		fail(http.StatusInternalServerError, "the scan job has an unexpected status")
	}
}

// scanJobKey returns the key of the job that req asks for. The status code of
// the error is that of the scanner specification.
func scanJobKey(req *http.Request) (job.ScanJobKey, *harbor.Error) {
	key := job.ScanJobKey{ID: req.PathValue("id")}
	if err := key.MIMEType.Parse(req.Header.Get(api.HeaderAccept)); err != nil {
		return key, &harbor.Error{HTTPCode: http.StatusNotImplemented, Message: err.Error()}
	}
	return key, nil
}
