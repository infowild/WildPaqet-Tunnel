package control

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/pelletier/go-toml/v2"
)

type Inspection struct {
	Config string    `json:"config"`
	Logs   string    `json:"logs,omitempty"`
	At     time.Time `json:"at"`
}

func sensitiveKey(key string) bool {
	key = strings.ToLower(key)
	if key == "key" {
		return true
	}
	for _, part := range []string{"secret", "token", "psk", "password", "passphrase", "credential", "private", "pairing", "auth_key", "api_key"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}
func redactConfig(value any, secrets *[]string) any {
	switch value := value.(type) {
	case map[string]any:
		for k, v := range value {
			if sensitiveKey(k) {
				if secret, ok := v.(string); ok && len(secret) > 0 {
					*secrets = append(*secrets, secret)
				}
				value[k] = "[redacted]"
			} else {
				value[k] = redactConfig(v, secrets)
			}
		}
	case []any:
		for index, v := range value {
			value[index] = redactConfig(v, secrets)
		}
	case []map[string]any:
		for _, v := range value {
			redactConfig(v, secrets)
		}
	}
	return value
}
func (i Instance) inspect(logPath string) (*Inspection, error) {
	f, err := os.Open(i.Config)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, fmt.Errorf("configuration too large")
	}
	var config map[string]any
	if i.Engine == WildPaqet {
		err = yaml.Unmarshal(raw, &config)
	} else {
		err = toml.Unmarshal(raw, &config)
	}
	if err != nil || config == nil {
		return nil, fmt.Errorf("configuration unavailable")
	}
	var secrets []string
	redactConfig(config, &secrets)
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(data) > 64<<10 {
		return nil, fmt.Errorf("configuration too large to inspect")
	}
	result := &Inspection{Config: string(data), At: time.Now().UTC()}
	if logPath != "" {
		if log, err := os.Open(logPath); err == nil {
			defer log.Close()
			info, err := log.Stat()
			if err == nil {
				_, _ = log.Seek(max(0, info.Size()-32<<10), io.SeekStart)
				tail, _ := io.ReadAll(io.LimitReader(log, 32<<10))
				s := string(tail)
				for _, secret := range secrets {
					s = strings.ReplaceAll(s, secret, "[redacted]")
				}
				lines := strings.Split(s, "\n")
				for n, line := range lines {
					if sensitiveKey(line) || strings.Contains(line, "hg1://") || strings.Contains(line, "BEGIN ") {
						lines[n] = "[sensitive log line redacted]"
					}
				}
				result.Logs = strings.Join(lines, "\n")
			}
		}
	}
	return result, nil
}

// Limit one local engine log file to 8 MiB. Logs stay in the private instance
// directory; inspection returns a small redacted tail.
type boundedLog struct {
	mu      sync.Mutex
	file    *os.File
	written int64
}

func (l *boundedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.written+int64(len(p)) > 8<<20 {
		if err := l.file.Truncate(0); err != nil {
			return 0, err
		}
		if _, err := l.file.Seek(0, io.SeekStart); err != nil {
			return 0, err
		}
		l.written = 0
	}
	n, err := l.file.Write(p)
	l.written += int64(n)
	return n, err
}
