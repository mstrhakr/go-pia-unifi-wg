package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/watchdog"
)

var errDaemonAlreadyConfigured = errors.New("daemon is already configured")

type backendFactory func(cfg config.Config) (watchdog.PIAClient, watchdog.UniFiClient, error)

// daemonController manages the transition from unconfigured standby mode to an active watchdog.
type daemonController struct {
	mu            sync.RWMutex
	parentCtx     context.Context
	logger        *slog.Logger
	standbyCfg    config.Config
	buildBackends backendFactory
	initialSync   bool

	active *watchdog.Daemon
	done   chan struct{}
}

func newDaemonController(parentCtx context.Context, standbyCfg config.Config, logger *slog.Logger, factory backendFactory, initialSync bool) *daemonController {
	return &daemonController{
		parentCtx:     parentCtx,
		logger:        logger,
		standbyCfg:    standbyCfg,
		buildBackends: factory,
		initialSync:   initialSync,
	}
}

func (c *daemonController) IsConfigured() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.active != nil
}

func (c *daemonController) Snapshot() watchdog.Snapshot {
	c.mu.RLock()
	active := c.active
	standbyCfg := c.standbyCfg
	c.mu.RUnlock()
	if active != nil {
		return active.Snapshot()
	}
	return watchdog.Snapshot{
		TunnelStatus:     "UNCONFIGURED",
		FailureThreshold: standbyCfg.FailureThreshold,
		Events: []watchdog.Event{{
			At:      time.Now().UTC(),
			Level:   "warn",
			Message: "Complete the Setup Wizard or set " + strings.Join(standbyCfg.Missing, ", ") + " to enable sync and monitoring.",
		}},
	}
}

func (c *daemonController) TriggerRotate(ctx context.Context, reason string) error {
	c.mu.RLock()
	active := c.active
	c.mu.RUnlock()
	if active == nil {
		return errors.New("daemon is not configured")
	}
	return active.TriggerRotate(ctx, reason)
}

func (c *daemonController) CreateClient(ctx context.Context) error {
	c.mu.RLock()
	active := c.active
	c.mu.RUnlock()
	if active == nil {
		return errors.New("daemon is not configured")
	}
	_, err := active.CreateClient(ctx, "manual_create", false)
	return err
}

func (c *daemonController) Activate(newCfg config.Config) error {
	c.mu.Lock()
	if c.active != nil {
		c.mu.Unlock()
		return errDaemonAlreadyConfigured
	}
	piaClient, uniFiClient, err := c.buildBackends(newCfg)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	daemon := watchdog.New(newCfg, piaClient, uniFiClient, c.logger)
	if err := attachNotifier(daemon, newCfg, c.logger); err != nil {
		c.mu.Unlock()
		return err
	}
	if c.initialSync {
		_ = daemon.TriggerRotate(c.parentCtx, "startup")
	}
	done := make(chan struct{})
	c.active = daemon
	c.done = done
	c.mu.Unlock()

	go func() {
		defer close(done)
		daemon.Run(c.parentCtx)
	}()
	c.logger.Info("watchdog activated from Setup Wizard",
		"client", newCfg.UniFiVPNClient,
		"regions", newCfg.PIARegions,
		"site", newCfg.UniFiSite)
	return nil
}

func (c *daemonController) Wait() {
	c.mu.RLock()
	done := c.done
	c.mu.RUnlock()
	if done != nil {
		<-done
	}
}
