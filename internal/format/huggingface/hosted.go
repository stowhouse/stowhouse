package huggingface

import (
	"errors"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

// NewHosted is written after the proxy.
func NewHosted(config.Repository, format.Deps) (http.Handler, error) { return nil, errors.New("todo") }
