package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"xworkmate-bridge/internal/acp"
	"xworkmate-bridge/internal/acpagentadapter"
	"xworkmate-bridge/internal/geminiadapter"
	"xworkmate-bridge/internal/hermesadapter"
	"xworkmate-bridge/internal/opencodeadapter"
	"xworkmate-bridge/internal/shared"
	"xworkmate-bridge/internal/telemetry"
)

var (
	buildCommit  = ""
	buildVersion = "v1.1.0"
	buildDate    = ""
)

func main() {
	os.Exit(run())
}

func run() int {
	// Intercept standard logs
	log.SetOutput(io.MultiWriter(os.Stdout, shared.GlobalLogBuffer))

	acp.SetRuntimeVersionInfo(acp.RuntimeVersionInfo{
		Commit:    buildCommit,
		Version:   buildVersion,
		BuildDate: buildDate,
	})

	if len(os.Args) < 2 {
		printUsage()
		return 1
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		shutdownTelemetry, err := telemetry.Setup(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: telemetry setup failed: %v\n", err)
			return 1
		}
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := shutdownTelemetry(shutdownCtx); err != nil {
				log.Printf("level=warn component=telemetry event=shutdown_failed error=%q", err)
			}
		}()

		if err := acp.Serve(ctx, args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
	case "adapter":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		shutdownTelemetry, err := telemetry.Setup(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: telemetry setup failed: %v\n", err)
			return 1
		}
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := shutdownTelemetry(shutdownCtx); err != nil {
				log.Printf("level=warn component=telemetry event=shutdown_failed error=%q", err)
			}
		}()

		if err := handleAdapterCommand(args); err != nil {
			fmt.Fprintf(os.Stderr, "Adapter error: %v\n", err)
			return 1
		}
	case "stdio":
		acp.RunStdio(os.Stdin, os.Stdout)
	case "version", "-v", "--version":
		if err := printBridgeVersionInfo(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		printUsage()
		return 1
	}
	return 0
}

func handleAdapterCommand(args []string) error {
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: xworkmate-bridge adapter <type> [options]\n")
		fmt.Fprintf(os.Stderr, "Supported types: gemini, hermes, opencode, acp-agent\n")
		return fmt.Errorf("missing adapter type")
	}

	adapterType := args[0]
	adapterArgs := args[1:]

	switch adapterType {
	case "gemini":
		return geminiadapter.Serve(adapterArgs)
	case "hermes":
		return hermesadapter.Serve(adapterArgs)
	case "opencode":
		return opencodeadapter.Serve(adapterArgs)
	case "acp-agent":
		return acpagentadapter.Serve(adapterArgs)
	default:
		return fmt.Errorf("unknown adapter type: %s", adapterType)
	}
}

func printUsage() {
	fmt.Printf("xworkmate-bridge %s\n\n", buildVersion)
	fmt.Println("Usage:")
	fmt.Println("  xworkmate-bridge serve [options]          Start the main ACP bridge server")
	fmt.Println("  xworkmate-bridge adapter <type> [options] Start a specific adapter (gemini, hermes, opencode, acp-agent)")
	fmt.Println("  xworkmate-bridge stdio                     Run the bridge over stdio")
	fmt.Println("  xworkmate-bridge version                   Print version info")
}

func printBridgeVersionInfo() error {
	payload := map[string]any{
		"status":     "ok",
		"commit":     buildCommit,
		"version":    buildVersion,
		"build-date": buildDate,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	fmt.Println(string(encoded))
	return nil
}
