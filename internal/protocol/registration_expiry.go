package protocol

import (
	"errors"
	"time"
)

// RegistrationExpiry is the optional deadline for consuming a one-use
// enrollment. Its zero value has no deadline. It is independent of TLS
// validity, the enrolled Node's lifetime and the credential issuer.
type RegistrationExpiry struct {
	deadline *time.Time
}

func ParseRegistrationExpiry(value string) (RegistrationExpiry, error) {
	if value == "" {
		return RegistrationExpiry{}, nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return RegistrationExpiry{}, errors.New("select an RFC3339 enrollment expiry or leave it absent")
	}
	return RegistrationExpiry{deadline: &t}, nil
}

func (e RegistrationExpiry) Deadline() *time.Time {
	return e.deadline
}

func (e RegistrationExpiry) ExpiredAt(now time.Time) bool {
	return e.deadline != nil && !e.deadline.After(now)
}
