package api

import (
	"net/http"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/registry"
)

// CheckRegistry is registry.Check with an error that is ready for WriteJSONError.
func CheckRegistry(config etc.Registry, rawURL string) *harbor.Error {
	if err := registry.Check(rawURL, config.AllowedURLs, config.InsecureAllowAny); err != nil {
		return &harbor.Error{HTTPCode: http.StatusUnprocessableEntity, Message: err.Error()}
	}
	return nil
}
