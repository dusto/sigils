package main

import (
	"log/slog"
	"os"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/dusto/sigils/cmd"
	"github.com/dusto/sigils/internal/version"
)

func main() {
	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{
			Namespace:    "sigils",
			ReportErrors: true,
		}),
	)

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})).With(
		"service", "sigils",
		"version", version.Version,
	)

	root := cmd.NewRoot(logger, registry)
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
