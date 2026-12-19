// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && !darwin

package netmon

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"sync"
	"time"

	"tailscale.com/types/logger"
)

func newPollingMon(logf logger.Logf, m *Monitor) (osMon, error) {
	return &pollingMon{
		logf: logf,
		m:    m,
		stop: make(chan struct{}),
	}, nil
}

// Android events bypass this fallback timer. Keep the upstream default
// for clients without a preference, including the in-process monitors.
func androidPollInterval(minutes string) time.Duration {
	switch minutes {
	case "30":
		return 30 * time.Minute
	case "60":
		return time.Hour
	default:
		return 10 * time.Minute
	}
}

// pollingMon polls the interface state when OS notifications are unavailable.
type pollingMon struct {
	logf logger.Logf
	m    *Monitor

	closeOnce sync.Once
	stop      chan struct{}
}

func (pm *pollingMon) Close() error {
	pm.closeOnce.Do(func() {
		close(pm.stop)
	})
	return nil
}

func (pm *pollingMon) isCloudRun() bool {
	// https: //cloud.google.com/run/docs/reference/container-contract#env-vars
	if os.Getenv("K_REVISION") == "" || os.Getenv("K_CONFIGURATION") == "" ||
		os.Getenv("K_SERVICE") == "" || os.Getenv("PORT") == "" {
		return false
	}
	vers, err := os.ReadFile("/proc/version")
	if err != nil {
		pm.logf("Failed to read /proc/version: %v", err)
		return false
	}
	return string(bytes.TrimSpace(vers)) == "Linux version 4.4.0 #1 SMP Sun Jan 10 15:06:54 PST 2016"
}

// TailSocks: a way to wake every polling monitor in the process at once.
//
// On Android the default interval is ten minutes, on the assumption that the
// app calls InjectEvent on its monitor when the network moves. A monitor that
// belongs to a library instead — tailcat's client, run inside the app — has
// no handle to call that on, so it would not notice a Wi-Fi to cellular
// switch for ten minutes. WakePollingMonitors makes each of them return from
// Receive now; the Monitor then re-reads the interfaces as after a poll.
var (
	pollWakeMu sync.Mutex
	pollWake   = make(chan struct{})
)

// WakePollingMonitors makes every polling monitor in this process poll now.
func WakePollingMonitors() {
	pollWakeMu.Lock()
	close(pollWake)
	pollWake = make(chan struct{})
	pollWakeMu.Unlock()
}

func pollWakeChan() <-chan struct{} {
	pollWakeMu.Lock()
	defer pollWakeMu.Unlock()
	return pollWake
}

func (pm *pollingMon) Receive() (message, error) {
	d := 10 * time.Second
	if runtime.GOOS == "android" {
		// We'll have Android notify the link monitor to wake up earlier,
		// so this can go very slowly there, to save battery.
		// https://github.com/tailscale/tailscale/issues/1427
		d = androidPollInterval(os.Getenv("TS_ANDROID_NETMON_MINUTES"))
	} else if pm.isCloudRun() {
		// Cloud Run routes never change at runtime. the containers are killed within
		// 15 minutes by default, set the interval long enough to be effectively infinite.
		pm.logf("monitor polling: Cloud Run detected, reduce polling interval to 24h")
		d = 24 * time.Hour
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	wake := pollWakeChan()
	for {
		select {
		case <-timer.C:
			return unspecifiedMessage{}, nil
		case <-wake:
			return unspecifiedMessage{}, nil
		case <-pm.stop:
			return nil, errors.New("stopped")
		}
	}
}
