package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Log kinds the SEER server accepts from an agent.
const (
	KindLinuxSyslog = "linux_syslog"
	KindWebAccess   = "web_access"
	KindTelemetry   = "agent_telemetry"
)

type Source struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
}

type Config struct {
	ServerURL string `json:"server_url"`
	APIKey    string `json:"api_key"`
	// Extra certificate authority to trust, e.g. SEER's internal CA.
	CAFile string `json:"ca_file"`
	// Plain http is refused unless this is set (or the server is local).
	AllowInsecureHTTP bool   `json:"allow_insecure_http"`
	StateDir          string `json:"state_dir"`
	// Empty means "detect the usual log files and keep looking".
	Sources          []Source `json:"sources"`
	FromBeginning    bool     `json:"from_beginning"`
	BatchSize        int      `json:"batch_size"`
	FlushSeconds     int      `json:"flush_interval_seconds"`
	HeartbeatSeconds int      `json:"heartbeat_seconds"`
	InventoryHours   int      `json:"inventory_hours"`
	MaxLineBytes     int      `json:"max_line_bytes"`
	// Watch listening ports, outbound connections and the gateway's
	// hardware address. On unless switched off.
	NetworkMonitoring      *bool `json:"network_monitoring"`
	NetworkIntervalSeconds int   `json:"network_interval_seconds"`
	// Watch logins, accounts, SSH keys, scheduled jobs and key files.
	// On unless switched off.
	ActivityMonitoring *bool `json:"activity_monitoring"`
	// Where the response helper listens (default shown in defaultResponderSocket).
	ResponderSocket string `json:"responder_socket"`
	// Extra web folders to watch for new or changed scripts.
	WatchWebPaths []string `json:"watch_web_paths"`
	// Windows only: Event Log channels to read instead of SEER's defaults
	// (every event in each listed channel is sent), and how often to look.
	EventChannels    []string `json:"event_channels"`
	EventPollSeconds int      `json:"event_poll_seconds"`
}

func (c *Config) ActivityEnabled() bool {
	return c.ActivityMonitoring == nil || *c.ActivityMonitoring
}

func (c *Config) NetworkEnabled() bool {
	return c.NetworkMonitoring == nil || *c.NetworkMonitoring
}

func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read config %s: %w", path, err)
	}

	var cfg Config

	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("config %s is not valid JSON: %w", path, err)
	}

	cfg.applyDefaults()

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) applyDefaults() {
	c.ServerURL = strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	c.APIKey = strings.TrimSpace(c.APIKey)

	if c.StateDir == "" {
		c.StateDir = defaultStateDir
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 500
	}
	if c.FlushSeconds <= 0 {
		c.FlushSeconds = 3
	}
	if c.HeartbeatSeconds <= 0 {
		c.HeartbeatSeconds = 30
	}
	if c.InventoryHours <= 0 {
		c.InventoryHours = 6
	}
	if c.MaxLineBytes <= 0 {
		c.MaxLineBytes = 8192
	}
	if c.NetworkIntervalSeconds < 2 {
		c.NetworkIntervalSeconds = 10
	}
	if c.EventPollSeconds <= 0 {
		c.EventPollSeconds = 5
	}
}

func (c *Config) Validate() error {
	if c.APIKey == "" {
		return errors.New("config: api_key is missing")
	}

	parsed, err := url.Parse(c.ServerURL)

	if err != nil || parsed.Host == "" {
		return errors.New("config: server_url must look like https://seer.example.com")
	}

	switch parsed.Scheme {
	case "https":
	case "http":
		host := parsed.Hostname()
		local := host == "localhost" || host == "127.0.0.1" || host == "::1"

		if !local && !c.AllowInsecureHTTP {
			return errors.New("config: server_url uses plain http, which would send the device key unencrypted; use https")
		}
	default:
		return errors.New("config: server_url must start with https://")
	}

	if c.BatchSize > 1000 {
		return errors.New("config: batch_size may not exceed 1000")
	}

	for _, path := range c.WatchWebPaths {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("config: watch_web_paths entry %q must be absolute", path)
		}
	}

	for _, source := range c.Sources {
		if source.Kind != KindLinuxSyslog && source.Kind != KindWebAccess {
			return fmt.Errorf("config: unknown source kind %q", source.Kind)
		}
		if !filepath.IsAbs(source.Path) {
			return fmt.Errorf("config: source path %q must be absolute", source.Path)
		}
	}

	return nil
}
