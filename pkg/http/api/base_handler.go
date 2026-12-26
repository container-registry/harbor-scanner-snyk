// Package api holds the HTTP server and the helpers shared by the API handlers.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

const (
	HeaderContentType = "Content-Type"
	HeaderAccept      = "Accept"
)

// MaxRequestBodySize bounds a request body. A scan request is a few kilobytes.
const MaxRequestBodySize = 1 << 20

// BaseHandler reads request bodies and writes responses for the API handlers.
type BaseHandler struct{}

// ReadJSON decodes the request body into dst. The body must hold one JSON value
// and nothing after it but white space. The returned error is ready for
// WriteJSONError. Do not log the body: a scan request carries registry credentials.
func (h *BaseHandler) ReadJSON(res http.ResponseWriter, req *http.Request, dst any) *harbor.Error {
	decoder := json.NewDecoder(http.MaxBytesReader(res, req.Body, MaxRequestBodySize))
	err := decoder.Decode(dst)
	if err == nil {
		_, err = decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err == nil {
			err = errors.New("more data after the JSON value")
		}
	}
	if tooLarge, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return &harbor.Error{
			HTTPCode: http.StatusRequestEntityTooLarge,
			Message:  fmt.Sprintf("request body exceeds %d bytes", tooLarge.Limit),
		}
	}
	return &harbor.Error{
		HTTPCode: http.StatusBadRequest,
		Message:  fmt.Sprintf("unmarshaling request body: %s", err),
	}
}

// WriteJSON encodes data before it sends the status, so that an encoding
// failure still reaches the client as an internal server error.
func (h *BaseHandler) WriteJSON(res http.ResponseWriter, data any, mimeType harbor.MIMEType, statusCode int) {
	body, err := json.Marshal(data)
	if err != nil {
		slog.Error("Error while encoding JSON", slog.String("err", err.Error()))
		h.SendInternalServerError(res)
		return
	}

	res.Header().Set(HeaderContentType, mimeType.String())
	res.WriteHeader(statusCode)
	if _, err := res.Write(append(body, '\n')); err != nil {
		slog.Error("Error while writing JSON", slog.String("err", err.Error()))
	}
}

// WriteJSONError writes err as the error body of the Harbor scanner API.
func (h *BaseHandler) WriteJSONError(res http.ResponseWriter, err harbor.Error) {
	data := struct {
		Err harbor.Error `json:"error"`
	}{err}

	h.WriteJSON(res, data, harbor.MimeTypeError, err.HTTPCode)
}

// SendInternalServerError writes a plain text 500 response.
func (h *BaseHandler) SendInternalServerError(res http.ResponseWriter) {
	http.Error(res, "Internal Server Error", http.StatusInternalServerError)
}
