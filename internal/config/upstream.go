package config

const (
	// urlEnv is the variable holding the base URL of the FRITZ!Box.
	urlEnv = "FRITZ_URL"
	// userEnv is used when there is no userFile.
	userEnv  = "FRITZ_USER"
	userFile = "fritz_user"

	passwordFile = "fritz_password"

	// tr064Port serves the official API, separately from the web interface.
	tr064Port = "49000"
)
