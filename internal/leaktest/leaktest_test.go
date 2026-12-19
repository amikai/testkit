package leaktest

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	VerifyMain(m)
}

func TestCheckDetectsPlantedLeakAndRecovers(t *testing.T) {
	base := Snapshot()

	stop := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		<-stop
	}()

	leaked := CheckWithTimeout(base, 25*time.Millisecond)
	if leaked == "" {
		close(stop)
		<-exited
		t.Fatal("CheckWithTimeout returned empty string for blocked goroutine")
	}
	if !strings.Contains(leaked, "leaktest_test.go") {
		close(stop)
		<-exited
		t.Fatalf("CheckWithTimeout output missing leaktest_test.go:\n%s", leaked)
	}

	close(stop)
	<-exited

	if after := Check(base); after != "" {
		t.Fatalf("Check after goroutine exit = %q, want empty", after)
	}
}

func TestVerifyMainFailsSubprocessOnPlantedLeak(t *testing.T) {
	if os.Getenv("LEAKTEST_PLANT_SUBPROC_LEAK") == "1" {
		ready := make(chan struct{})
		go func() {
			close(ready)
			select {}
		}()
		<-ready
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestVerifyMainFailsSubprocessOnPlantedLeak$")
	cmd.Env = append(os.Environ(), "LEAKTEST_PLANT_SUBPROC_LEAK=1")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("subprocess err = %v, want exit code 1; output:\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, "leaktest: leaked goroutines after package tests:") || !strings.Contains(text, "leaktest_test.go") {
		t.Fatalf("subprocess output missing expected leak report:\n%s", text)
	}
}
