// Package collect defines the read-only collector interface used by every platform.
package collect

import (
	"context"

	"github.com/jakekiernan/nhi-census/internal/model"
)

// Collector inventories non-human identities from one platform.
// Implementations must only perform read operations against remote APIs.
type Collector interface {
	Name() string
	Collect(ctx context.Context) ([]model.Identity, error)
}
