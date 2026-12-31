// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

// tailsocksStartupConfig is the optional JSON configuration loaded from
// --tailsocks-config=<path> (or the TAILSOCKS_CONFIG environment variable)
// early in tailscaled startup before flags and envknobs are read.
type tailsocksStartupConfig struct {
	StateDir     string            `json:"stateDir,omitempty"`
	Socket       string            `json:"socket,omitempty"`
	Tun          string            `json:"tun,omitempty"`
	Socks5Server string            `json:"socks5Server,omitempty"`
	HTTPProxy    string            `json:"httpProxy,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
}

// findTailsocksConfigPath resolves the config file path from CLI arguments
// (--tailsocks-config=<path> or --tailsocks-config <path>, single or double
// dash), falling back to TAILSOCKS_CONFIG if not specified on the command line.
func findTailsocksConfigPath(argv []string) string {
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			break
		}
		if v, ok := cutFlagValue(arg, "tailsocks-config"); ok {
			return v
		}
		if arg == "--tailsocks-config" || arg == "-tailsocks-config" {
			if i+1 < len(argv) {
				return argv[i+1]
			}
			// Let flag.Parse report the missing argument error.
			return ""
		}
	}
	return os.Getenv("TAILSOCKS_CONFIG")
}

func cutFlagValue(arg, name string) (string, bool) {
	if v, ok := strings.CutPrefix(arg, "--"+name+"="); ok {
		return v, true
	}
	if v, ok := strings.CutPrefix(arg, "-"+name+"="); ok {
		return v, true
	}
	return "", false
}

// loadTailsocksStartupConfigFromArgs checks argv (and TAILSOCKS_CONFIG) for a
// config path, loads the JSON file, and populates any unset environment
// variables from cfg.Env via os.Setenv.
func loadTailsocksStartupConfigFromArgs(argv []string) (*tailsocksStartupConfig, error) {
	path := findTailsocksConfigPath(argv)
	if path == "" {
		return nil, nil
	}
	cfg, err := loadTailsocksStartupConfig(path)
	if err != nil {
		return nil, err
	}
	if err := applyTailsocksStartupEnv(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func loadTailsocksStartupConfig(path string) (*tailsocksStartupConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tailsocks config %q: %w", path, err)
	}
	var cfg tailsocksStartupConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("tailsocks config %q: invalid JSON: %w", path, err)
	}
	return &cfg, nil
}

// applyTailsocksStartupEnv sets every key/value in cfg.Env that is not already
// present in the process environment.
func applyTailsocksStartupEnv(cfg *tailsocksStartupConfig) error {
	if cfg == nil {
		return nil
	}
	for k, v := range cfg.Env {
		if k == "" {
			continue
		}
		if _, exists := os.LookupEnv(k); exists {
			continue
		}
		if err := os.Setenv(k, v); err != nil {
			return fmt.Errorf("tailsocks config: setenv %q: %w", k, err)
		}
	}
	return nil
}

// applyTailsocksStartupConfigFlags applies typed startup fields from cfg to
// args for any flag that was not explicitly provided on the command line.
func applyTailsocksStartupConfigFlags(cfg *tailsocksStartupConfig) {
	if cfg == nil {
		return
	}
	visited := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	applyTailsocksStartupConfig(cfg, visited)
}

func applyTailsocksStartupConfig(cfg *tailsocksStartupConfig, visited map[string]bool) {
	if cfg == nil {
		return
	}
	if cfg.StateDir != "" && !visited["statedir"] {
		args.statedir = cfg.StateDir
	}
	if cfg.Socket != "" && !visited["socket"] {
		args.socketpath = cfg.Socket
	}
	if cfg.Tun != "" && !visited["tun"] {
		args.tunname = cfg.Tun
	}
	if cfg.Socks5Server != "" && !visited["socks5-server"] {
		args.socksAddr = cfg.Socks5Server
	}
	if cfg.HTTPProxy != "" && !visited["outbound-http-proxy-listen"] {
		args.httpProxyAddr = cfg.HTTPProxy
	}
}
