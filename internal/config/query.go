package config

// Query configures the query language over stored artifacts and build
// records (ADR 0145): POST /api/v1/query and what is below it. The block is
// read from the file only and applied on restart.
type Query struct {
	// Enabled serves the endpoint. Off by default: it then answers 404,
	// as before it existed.
	Enabled bool `yaml:"enabled"`
	// MaxConcurrent is how many queries run at once on one replica, 1 to
	// MaxQueryConcurrent; one more is answered 429. Each holds a database
	// connection for at most its time limit. Default 4.
	MaxConcurrent int `yaml:"max_concurrent"`
}

// MaxQueryConcurrent is the most queries one replica runs at once.
const MaxQueryConcurrent = 64

const defaultQueryConcurrent = 4

func defaultQuery() Query { return Query{MaxConcurrent: defaultQueryConcurrent} }

func (v *validator) query(q *Query) {
	if q.MaxConcurrent < 1 || q.MaxConcurrent > MaxQueryConcurrent {
		v.add("query.max_concurrent", "must be between 1 and %d, got %d", MaxQueryConcurrent, q.MaxConcurrent)
	}
}
