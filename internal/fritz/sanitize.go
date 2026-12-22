package fritz

import (
	"regexp"
	"strings"
)

const redactedValue = "[redacted]"

// minSecretLength keeps an absurdly short password from blanking out normal text.
const minSecretLength = 4

var (
	keyStripper = strings.NewReplacer("_", "", "-", "")
	sidRE       = regexp.MustCompile(`(?i)\bsid=[0-9a-z]+`)
)

var sensitiveSubstrings = []string{
	"password",
	"passwd",
	"passphrase",
	"secret",
	"presharedkey",
	"privatekey",
	"apikey",
	"authkey",
	"wepkey",
	"token",
	"sessionid",
	"urlsid",
	"username",
	"provisioningcode",
	"serialnumber",
}

// Sanitize recursively clones a decoded value while redacting sensitive fields
// and scrubbing session IDs and any occurrences of extraSecrets from strings.
func Sanitize(v any, extraSecrets ...string) any {
	var secrets []string
	for _, s := range extraSecrets {
		if len(s) >= minSecretLength {
			secrets = append(secrets, s)
		}
	}
	return sanitizeValue(v, secrets)
}

func sanitizeValue(v any, secrets []string) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if _, isBool := item.(bool); !isBool && isSensitiveKey(k) {
				out[k] = redactedValue
				continue
			}
			out[k] = sanitizeValue(item, secrets)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = sanitizeValue(item, secrets)
		}
		return out
	case string:
		return scrubString(val, secrets)
	default:
		return val
	}
}

func isSensitiveKey(key string) bool {
	stripped := strings.TrimPrefix(keyStripper.Replace(strings.ToLower(strings.TrimSpace(key))), "new")
	for _, sub := range sensitiveSubstrings {
		if strings.Contains(stripped, sub) {
			return true
		}
	}
	// "ssid" and "bssid" are fine, a session ID is not.
	return stripped == "sid" || strings.HasSuffix(stripped, "psk")
}

func scrubString(s string, secrets []string) string {
	for _, sec := range secrets {
		s = strings.ReplaceAll(s, sec, redactedValue)
	}
	return sidRE.ReplaceAllString(s, "sid="+redactedValue)
}
