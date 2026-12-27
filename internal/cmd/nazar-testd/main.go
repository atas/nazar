// Command nazar-testd runs the nazar core with the fake platform and a
// software "enclave", for integration tests. It is never installed.
//
//	nazar-testd -home DIR [-script FILE] [-known-hosts FILE] [-timeout 5s]
//
// Its audit log is DIR/audit.log.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/daemon"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/internal/testd"
)

func main() {
	home := flag.String("home", "", "home directory to use instead of $HOME (required)")
	script := flag.String("script", "", "scenario JSON file (re-read on every use)")
	knownHosts := flag.String("known-hosts", "", "known_hosts file (default <home>/.ssh/known_hosts)")
	timeout := flag.Duration("timeout", 5*time.Second, "gate timeout")
	flag.Parse()
	if *home == "" {
		fmt.Fprintln(os.Stderr, "nazar-testd: -home is required")
		os.Exit(2)
	}
	f := fake.New(time.Now())
	testd.New(f, *script)
	d, err := daemon.New(daemon.Options{
		Platform: f, Vault: fake.NewVault(), AuditSink: &audit.FileSink{Path: filepath.Join(*home, "audit.log")}, Home: *home, KnownHosts: *knownHosts,
		PollInterval: 100 * time.Millisecond, GateTimeout: func() time.Duration { return *timeout },
		Logf: func(format string, args ...any) { log.Printf(format, args...) },
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	log.Printf("nazar-testd: home=%s", *home)
	if err := d.Run(ctx); err != nil {
		log.Fatal(err)
	}
}
