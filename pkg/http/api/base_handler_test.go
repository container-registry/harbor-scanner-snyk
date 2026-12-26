package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

func TestBaseHandler_ReadJSON(t *testing.T) {
	testCases := []struct {
		name, body, expectedMessage string
		expectedCode                int
	}{
		{name: "valid", body: `{"id":"job"}`},
		{name: "trailing newline", body: `{"id":"job"}` + "\n"},
		{
			name: "second value", body: `{"id":"job"}{"id":"other"}`,
			expectedCode: http.StatusBadRequest, expectedMessage: "unmarshaling request body: more data after the JSON value",
		},
		{
			name: "trailing text", body: `{"id":"job"} x`,
			expectedCode: http.StatusBadRequest, expectedMessage: "unmarshaling request body: invalid character 'x' looking for beginning of value",
		},
		{
			name: "too large after the value", body: `{"id":"job"}` + strings.Repeat(" ", MaxRequestBodySize),
			expectedCode: http.StatusRequestEntityTooLarge, expectedMessage: "request body exceeds 1048576 bytes",
		},
		{name: "malformed", body: `{"id":`, expectedCode: http.StatusBadRequest, expectedMessage: "unmarshaling request body: unexpected EOF"},
		{name: "empty", expectedCode: http.StatusBadRequest, expectedMessage: "unmarshaling request body: EOF"},
		{
			name: "too large", body: `{"id":"` + strings.Repeat("a", MaxRequestBodySize) + `"}`,
			expectedCode: http.StatusRequestEntityTooLarge, expectedMessage: "request body exceeds 1048576 bytes",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var got harbor.ScanResponse
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			err := new(BaseHandler).ReadJSON(httptest.NewRecorder(), req, &got)
			if tc.expectedCode == 0 {
				require.Nil(t, err)
				assert.Equal(t, "job", got.ID)
				return
			}
			assert.Equal(t, &harbor.Error{HTTPCode: tc.expectedCode, Message: tc.expectedMessage}, err)
		})
	}
}

func TestBaseHandler_WriteJSON(t *testing.T) {
	recorder := httptest.NewRecorder()
	new(BaseHandler).WriteJSON(recorder, harbor.ScanResponse{ID: "job"}, harbor.MimeTypeScanResponse, http.StatusAccepted)

	assert.Equal(t, http.StatusAccepted, recorder.Code)
	assert.Equal(t, harbor.MimeTypeScanResponse.String(), recorder.Header().Get(HeaderContentType))
	assert.JSONEq(t, `{"id":"job"}`, recorder.Body.String())
}

func TestBaseHandler_WriteJSON_EncodingFailure(t *testing.T) {
	recorder := httptest.NewRecorder()
	new(BaseHandler).WriteJSON(recorder, make(chan int), harbor.MimeTypeScanResponse, http.StatusAccepted)

	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	assert.Equal(t, "Internal Server Error\n", recorder.Body.String())
}

func TestBaseHandler_WriteJSONError(t *testing.T) {
	recorder := httptest.NewRecorder()
	new(BaseHandler).WriteJSONError(recorder, harbor.Error{HTTPCode: http.StatusBadRequest, Message: "Invalid request"})

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, harbor.MimeTypeError.String(), recorder.Header().Get(HeaderContentType))
	assert.JSONEq(t, `{"error":{"message":"Invalid request"}}`, recorder.Body.String())
}
