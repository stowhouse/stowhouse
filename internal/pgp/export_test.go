package pgp

import "time"

// ParseSigningKey is parseSigningKey for one key, which must not have
// expired.
func ParseSigningKey(data []byte, now time.Time) (*Signer, error) {
	s, err := parseSigningKey(data, now)
	if err != nil {
		return nil, err
	}
	return s, nil
}
