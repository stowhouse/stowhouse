package config

import (
	"log/slog"
	"net"
	"net/netip"
	"strconv"
)

// The values of log.level.
const (
	LogDebug = "debug"
	LogInfo  = "info"
	LogWarn  = "warn"
	LogError = "error"
)

var logLevels = map[string]slog.Level{
	LogDebug: slog.LevelDebug, LogInfo: slog.LevelInfo, LogWarn: slog.LevelWarn, LogError: slog.LevelError,
}

// Log configures the operational log of `stowhouse serve`.
type Log struct {
	// Level is the least severe level written: LogDebug, LogInfo, LogWarn
	// or LogError. The access log's lines have level info. The audit log
	// is not affected. Default LogInfo.
	Level string `yaml:"level"`
}

// SlogLevel returns Level for log/slog; info for a Log that did not pass
// Validate.
func (l Log) SlogLevel() slog.Level { return logLevels[l.Level] }

// Profiling serves the Go runtime's profiles (net/http/pprof) for a person
// on the server's machine. They tell a lot about the process, and taking
// one costs CPU, so they are never on the main listener (ADR 0117).
type Profiling struct {
	// Listen is the loopback IP address and port to serve them on, such as
	// "127.0.0.1:6060". Names, "localhost" too, and any other address are
	// refused. Default empty: off.
	Listen string `yaml:"listen"`
}

// observability validates the log and profiling blocks.
func (v *validator) observability(c *Config) {
	if _, ok := logLevels[c.Log.Level]; !ok {
		v.add("log.level", "must be %s, %s, %s or %s, got %q", LogDebug, LogInfo, LogWarn, LogError, c.Log.Level)
	}
	if c.Profiling.Listen == "" {
		return
	}
	host, port, err := net.SplitHostPort(c.Profiling.Listen)
	if err != nil {
		v.add("profiling.listen", "must be a loopback address and port such as 127.0.0.1:6060: %v", err)
		return
	}
	if ip, err := netip.ParseAddr(host); err != nil || !ip.Unmap().IsLoopback() {
		v.add("profiling.listen", "%q is not a loopback IP address (127.0.0.1 or [::1]); the profiles are for this machine only", host)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || port != strconv.FormatUint(n, 10) {
		v.add("profiling.listen", "port %q must be a number from 0 to 65535", port)
	}
}
