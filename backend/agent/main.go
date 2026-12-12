// SEER agent: reads a server's own logs and sends them to SEER.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	configPath := flag.String("config", defaultConfigPath, "path to the agent config file")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "SEER agent %s\n\nUsage: seer-agent [-config file] [run|check|version]\n\n"+
			"  run      collect logs and send them to SEER (default)\n"+
			"  check    prove this machine can reach SEER, then exit\n"+
			"  service  started by Windows to run the SEER Agent service\n"+
			"  responder        run the response helper (Linux root helper; installed with SEER_RESPONSE=1)\n"+
			"  responder-reset  remove every block and lock SEER added, right now\n"+
			"  version  print the version\n", version)
	}
	flag.Parse()

	command := "run"
	if flag.NArg() > 0 {
		command = flag.Arg(0)
	}

	switch command {
	case "version":
		fmt.Println(version)
	case "check":
		os.Exit(runCheck(*configPath))
	case "run":
		os.Exit(runAgent(*configPath))
	case "service":
		os.Exit(runService(*configPath))
	case "responder":
		os.Exit(runResponder(defaultResponderConfigPath))
	case "responder-reset":
		os.Exit(runResponderReset(defaultResponderConfigPath))
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func runCheck(configPath string) int {
	config, err := LoadConfig(configPath)
	if err != nil {
		fmt.Println("FAILED:", err)
		return 1
	}

	client, err := NewClient(config)
	if err != nil {
		fmt.Println("FAILED:", err)
		return 1
	}

	status := NewStatus()
	supervisor := &Supervisor{Config: config, Status: status}

	for _, source := range supervisor.candidates() {
		if !fileExists(source.Path) {
			continue
		}

		status.Watch(source.Kind, source.Path)

		if err := checkReadable(source.Path); err != nil {
			status.SetUnreadable(source.Path, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	device, err := sendHeartbeat(ctx, client, status)
	if err != nil {
		fmt.Println("FAILED: could not reach SEER:", err)
		return 1
	}

	watching, unreadable, _ := status.Snapshot()

	fmt.Printf("OK: connected to SEER as %q\n", device)

	if checkPlatform(status) {
		return 0
	}

	if len(watching) == 0 {
		fmt.Println("WARNING: no log files found to monitor (is rsyslog or a web server installed?)")
	}

	for _, item := range watching {
		fmt.Printf("  reading %s (%s)\n", item.Path, item.Kind)
	}

	for _, path := range unreadable {
		fmt.Printf("  WARNING: cannot read %s: the agent has no permission\n", path)
	}

	return 0
}

func runAgent(configPath string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return runAgentWith(ctx, configPath)
}

// runAgentWith runs the agent until ctx ends: from a terminal (Ctrl+C or
// SIGTERM) or as a Windows service (Stop).
func runAgentWith(ctx context.Context, configPath string) int {
	config, err := LoadConfig(configPath)
	if err != nil {
		log.Print(err)
		return 1
	}

	client, err := NewClient(config)
	if err != nil {
		log.Print(err)
		return 1
	}

	log.Printf("seer-agent %s starting, sending to %s", version, config.ServerURL)

	state := LoadState(config.StateDir)
	status := NewStatus()
	records := make(chan Record, config.BatchSize*2)

	shipper := &Shipper{
		Client: client, In: records, State: state, Status: status,
		BatchSize: config.BatchSize,
		Flush:     time.Duration(config.FlushSeconds) * time.Second,
	}

	supervisor := &Supervisor{Config: config, State: state, Status: status, Out: records}

	done := make(chan struct{}, 8)
	workers := 3
	run := func(function func()) {
		go func() {
			function()
			done <- struct{}{}
		}()
	}

	run(func() { shipper.Run(ctx) })
	run(func() { supervisor.Run(ctx) })
	run(func() { runHeartbeats(ctx, client, status, time.Duration(config.HeartbeatSeconds)*time.Second) })

	if hostSensorsSupported && config.NetworkEnabled() {
		sensor := NewNetworkSensor(records, state, status, time.Duration(config.NetworkIntervalSeconds)*time.Second)
		workers++
		run(func() { sensor.Run(ctx) })
	}

	if hostSensorsSupported && config.ActivityEnabled() {
		activity := NewActivitySensor(records, state, status, config.WatchWebPaths)
		workers++
		run(func() { activity.Run(ctx) })
	}

	workers += startPlatformWorkers(ctx, config, records, state, status, run)

	go runCourier(ctx, client, status, config.responderSocket(), 10*time.Second)

	go runInventory(ctx, client, time.Duration(config.InventoryHours)*time.Hour)

	// Save positions regularly as well as after each delivery.
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = state.Save()
			}
		}
	}()

	<-ctx.Done()
	log.Print("stopping")

	for range workers {
		<-done
	}

	_ = state.Save()
	return 0
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil || !os.IsNotExist(err)
}
