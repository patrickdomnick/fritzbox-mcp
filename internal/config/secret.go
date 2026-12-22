package config

import "log/slog"

const redacted = "[redacted]"

// Secret holds a credential. Formatting, logging or JSON-encoding it never
// reveals the value; call Reveal only where the value is actually sent.
type Secret string

func (s Secret) Reveal() string             { return string(s) }
func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
