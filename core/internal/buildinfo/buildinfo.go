package buildinfo

import "runtime/debug"

// Version is the release base shared by the Controller, Agent and core.
const Version = "v4.0.0-rc.11"

func setting(name string) string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, field := range info.Settings {
			if field.Key == name && field.Value != "" {
				return field.Value
			}
		}
	}
	return "unknown"
}

func Commit() string { return setting("vcs.revision") }
func Modified() bool { return setting("vcs.modified") == "true" }

func Label(version, commit string) string {
	if commit == "unknown" || len(commit) < 8 {
		return version
	}
	return version + "+" + commit[:8]
}

func CurrentLabel() string {
	label := Label(Version, Commit())
	if Modified() {
		label += "-dirty"
	}
	return label
}
