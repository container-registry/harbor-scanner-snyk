package snyk

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

// Image is an image on disk, in a form that the CLI reads.
type Image struct {
	// Archive is the path for the docker-archive: prefix of the CLI, which sends
	// the names of the file and its directory to Snyk. They are always the same.
	Archive string
	OS      OS

	dir string
}

// PullImage writes the image of the request to an archive in a new temporary
// directory. The caller must call Remove. The archive has the layers of the image,
// but not its name and configuration; see writeArchive. maxSize is the limit for the
// archive in bytes, and ctx has the time limit.
//
// The error is a *ScanError, or the one of ctx if the scan was canceled. No
// credential of the request is in it.
func PullImage(ctx context.Context, request harbor.ScanRequest, maxSize int64) (*Image, error) {
	dir, err := os.MkdirTemp("", "snyk-scan-")
	if err != nil {
		return nil, pullError(ctx, err, request.Registry)
	}
	image := &Image{Archive: filepath.Join(dir, "image", "image.tar"), dir: dir}
	if err := image.pull(ctx, request, maxSize); err != nil {
		image.Remove()
		return nil, pullError(ctx, err, request.Registry)
	}
	return image, nil
}

// Remove deletes the archive and its directory.
func (i *Image) Remove() {
	if err := os.RemoveAll(i.dir); err != nil {
		slog.Warn("Removing the directory of a scan failed", slog.Any("error", err))
	}
}

func (i *Image) pull(ctx context.Context, request harbor.ScanRequest, maxSize int64) error {
	source, err := findImage(ctx, request)
	if err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Dir(i.Archive), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(i.Archive, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := writeArchive(file, source, maxSize); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}

	// The OS comes from the archive, so from what the CLI gets.
	archived, err := tarball.ImageFromPath(i.Archive, nil)
	if err != nil {
		return err
	}
	rootfs := mutate.Extract(archived)
	defer rootfs.Close()
	defer context.AfterFunc(ctx, func() { _ = rootfs.Close() })()
	if i.OS, err = ReadOS(rootfs); err != nil {
		return err
	}
	// Extract ends the tar stream also after an error, and only then reports it.
	if _, err := io.Copy(io.Discard, rootfs); err != nil {
		return &ScanError{Reason: "the files of the image cannot be read", Err: err}
	}
	return nil
}

// maxConfig bounds the configuration of an image, which is kept in memory.
const maxConfig = 8 << 20

// findImage returns the image with the digest of the request. Its layers are not
// read yet.
func findImage(ctx context.Context, request harbor.ScanRequest) (v1.Image, error) {
	ref, plainHTTP, err := request.GetImageRef()
	if err != nil {
		return nil, err
	}
	var options []name.Option
	scheme := "https"
	if plainHTTP {
		options, scheme = append(options, name.Insecure), "http"
	}
	digest, err := name.NewDigest(ref, options...)
	if err != nil {
		return nil, err
	}
	username, password := credentials(request.Registry)
	found, err := remote.Get(digest, remote.WithContext(ctx),
		remote.WithAuth(&authn.Basic{Username: username, Password: password}),
		remote.WithTransport(oneScheme{host: digest.RegistryStr(), scheme: scheme}))
	if err != nil {
		return nil, err
	}
	if !found.MediaType.IsImage() {
		return nil, notAnImage()
	}
	image, err := found.Image()
	if err != nil {
		return nil, err
	}
	manifest, err := image.Manifest()
	if err != nil {
		return nil, err
	}
	if !manifest.Config.MediaType.IsConfig() {
		return nil, notAnImage()
	}
	// The library reads no more than this size, but has no limit for a negative one.
	if manifest.Config.Size < 0 || manifest.Config.Size > maxConfig {
		return nil, &ScanError{Reason: "the configuration of the image is too large"}
	}
	for _, layer := range manifest.Layers {
		// The author of the image chooses the URLs, so they must not be called.
		if !layer.MediaType.IsLayer() || !layer.MediaType.IsDistributable() || len(layer.URLs) > 0 {
			return nil, notAnImage()
		}
	}
	return image, nil
}

// oneScheme refuses plain HTTP to every host if the URL of the registry has https: a
// redirect or the address for the token can name another server, and the library sends
// the credentials there. It also refuses https to a registry with http, because the
// library tries both schemes. Other servers can have https then.
type oneScheme struct{ host, scheme string }

func (o oneScheme) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != o.scheme && (o.scheme == "https" || r.URL.Host == o.host) {
		return nil, fmt.Errorf("a request with %s for a registry with %s", r.URL.Scheme, o.scheme)
	}
	return remote.DefaultTransport.RoundTrip(r)
}

func credentials(registry harbor.Registry) (username, password string) {
	parser := http.Request{Header: http.Header{"Authorization": {registry.Authorization}}}
	username, password, _ = parser.BasicAuth()
	return username, password
}

func notAnImage() error {
	return &ScanError{Reason: "the artifact is not a container image, or it has content of a type that is not supported"}
}

// pullError returns the error of PullImage for err.
func pullError(ctx context.Context, err error, registry harbor.Registry) error {
	switch ctxErr := ctx.Err(); {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return &ScanError{Reason: "the registry did not deliver the image within the time limit of the scan", Temporary: true}
	case ctxErr != nil:
		return ctxErr
	}
	if scanErr, ok := errors.AsType[*ScanError](err); ok {
		return scanErr
	}

	username, password := credentials(registry)
	cause := errors.New(mask(err.Error(), username, password))
	if _, ok := errors.AsType[*fs.PathError](err); ok {
		return &ScanError{Reason: "the adapter could not store the image, see the adapter log", Err: cause, Temporary: true}
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return &ScanError{Reason: "the TLS certificate of the registry cannot be verified", Err: cause}
	}
	if answer, ok := errors.AsType[*transport.Error](err); ok {
		switch answer.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return &ScanError{Reason: "the registry refused the credentials of the scan", Err: cause}
		case http.StatusNotFound:
			return &ScanError{Reason: "the image does not exist in the registry", Err: cause}
		}
	}
	return &ScanError{Reason: "the image could not be read from the registry", Err: cause, Temporary: true}
}

var (
	// urlQuery finds the query of a URL. The storage behind a registry gets signed URLs.
	urlQuery = regexp.MustCompile(`(://[^\s"'?]*)\?[^\s"']*`)
	// authorization finds the value of an Authorization header.
	authorization = regexp.MustCompile(`(?i)\b(basic|bearer) [\w.~+/=-]+`)
)

// maxLogText bounds what the log gets from a registry or from the CLI.
const maxLogText = 2000

// mask prepares text from outside for the log. It removes the secrets, authorization
// values and all queries of URLs.
func mask(text string, secrets ...string) string {
	const masked = "[redacted]"
	secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(strings.Join(secrets, ":"))))
	// One can be a part of another.
	slices.SortFunc(secrets, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, masked)
			text = strings.ReplaceAll(text, url.QueryEscape(secret), masked)
		}
	}
	text = authorization.ReplaceAllString(text, "$1 "+masked)
	text = urlQuery.ReplaceAllString(text, "$1?"+masked)
	if len(text) > maxLogText {
		text = text[:maxLogText] + "..."
	}
	return strings.ToValidUTF8(text, "")
}
