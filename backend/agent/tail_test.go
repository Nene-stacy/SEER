//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func init() { pollInterval = 10 * time.Millisecond }

type harness struct {
	dir    string
	path   string
	state  *State
	out    chan Record
	cancel context.CancelFunc
	done   chan struct{}
}

func startTailer(t *testing.T, fromBeginning bool, state *State) *harness {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")

	if state == nil {
		state = LoadState(dir)
	}

	return restartTailer(t, &harness{dir: dir, path: path, state: state}, fromBeginning)
}

func restartTailer(t *testing.T, h *harness, fromBeginning bool) *harness {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	h.out = make(chan Record, 100)
	h.cancel = cancel
	h.done = make(chan struct{})

	tailer := &Tailer{
		Kind: KindLinuxSyslog, Path: h.path, State: h.state, Out: h.out,
		Status: NewStatus(), FromBeginning: fromBeginning, MaxLineBytes: 100,
	}

	go func() {
		tailer.Run(ctx)
		close(h.done)
	}()

	t.Cleanup(func() { cancel() })
	return h
}

func (h *harness) stop() {
	h.cancel()
	<-h.done
}

func (h *harness) write(t *testing.T, text string) {
	t.Helper()

	file, err := os.OpenFile(h.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	if _, err := file.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) expect(t *testing.T, lines ...string) []Record {
	t.Helper()

	var got []Record

	for _, want := range lines {
		select {
		case record := <-h.out:
			if record.Line != want {
				t.Fatalf("got line %q, want %q", record.Line, want)
			}
			got = append(got, record)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %q", want)
		}
	}

	return got
}

func (h *harness) expectNothing(t *testing.T) {
	t.Helper()

	select {
	case record := <-h.out:
		t.Fatalf("unexpected line %q", record.Line)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestFirstRunIgnoresOldLinesAndFollowsNewOnes(t *testing.T) {
	dir := t.TempDir()
	h := &harness{dir: dir, path: filepath.Join(dir, "auth.log"), state: LoadState(dir)}
	h.write(t, "old line 1\nold line 2\n")

	restartTailer(t, h, false)
	h.expectNothing(t)

	h.write(t, "new line\n")
	h.expect(t, "new line")
}

func TestFromBeginningReadsExistingLines(t *testing.T) {
	dir := t.TempDir()
	h := &harness{dir: dir, path: filepath.Join(dir, "auth.log"), state: LoadState(dir)}
	h.write(t, "one\ntwo\n")

	restartTailer(t, h, true)
	h.expect(t, "one", "two")
}

func TestHalfWrittenLineIsHeldUntilComplete(t *testing.T) {
	h := startTailer(t, true, nil)
	h.write(t, "Failed password for ro")
	h.expectNothing(t)

	h.write(t, "ot from 203.0.113.9\nnext\n")
	h.expect(t, "Failed password for root from 203.0.113.9", "next")
}

func TestRecordIDsAreUniqueForIdenticalLines(t *testing.T) {
	h := startTailer(t, true, nil)
	h.write(t, "same\nsame\n")

	records := h.expect(t, "same", "same")

	if records[0].ID == records[1].ID {
		t.Fatalf("identical lines must have different IDs, both are %s", records[0].ID)
	}
}

func TestRotationLosesNothing(t *testing.T) {
	h := startTailer(t, true, nil)
	h.write(t, "before rotation\n")
	h.expect(t, "before rotation")

	// logrotate: move the file away, start a new one.
	if err := os.Rename(h.path, h.path+".1"); err != nil {
		t.Fatal(err)
	}
	h.write(t, "after rotation\n")

	h.expect(t, "after rotation")
}

func TestLinesWrittenToOldFileJustBeforeRotationAreStillRead(t *testing.T) {
	h := startTailer(t, true, nil)
	h.write(t, "first\n")
	h.expect(t, "first")

	old, err := os.OpenFile(h.path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()

	if err := os.Rename(h.path, h.path+".1"); err != nil {
		t.Fatal(err)
	}
	if _, err := old.WriteString("late line\n"); err != nil {
		t.Fatal(err)
	}
	h.write(t, "fresh file line\n")

	h.expect(t, "late line", "fresh file line")
}

func TestTruncationRestartsFromTheTop(t *testing.T) {
	h := startTailer(t, true, nil)
	h.write(t, "a long first line that will disappear\n")
	h.expect(t, "a long first line that will disappear")

	if err := os.Truncate(h.path, 0); err != nil {
		t.Fatal(err)
	}
	h.write(t, "x\n")

	h.expect(t, "x")
}

func TestFileThatAppearsLaterIsPickedUp(t *testing.T) {
	h := startTailer(t, true, nil)
	h.expectNothing(t)

	h.write(t, "hello\n")
	h.expect(t, "hello")
}

func TestOverlongLinesAreCutNotDropped(t *testing.T) {
	h := startTailer(t, true, nil)

	long := ""
	for i := 0; i < 500; i++ {
		long += "x"
	}
	h.write(t, long+"\nshort\n")

	records := h.expect(t, long[:100], "short")
	_ = records
}

func TestRestartResumesFromConfirmedPositionOnly(t *testing.T) {
	h := startTailer(t, true, nil)
	h.write(t, "one\ntwo\nthree\n")
	records := h.expect(t, "one", "two", "three")

	// Only "one" and "two" were confirmed by the server.
	h.state.Ack(h.path, records[1].Inode, records[1].End)
	h.stop()

	restartTailer(t, h, false)
	h.expect(t, "three") // not confirmed, so it is sent again
	h.expectNothing(t)
}

func TestRotationWhileAgentWasStoppedReadsTheNewFile(t *testing.T) {
	h := startTailer(t, true, nil)
	h.write(t, "one\n")
	records := h.expect(t, "one")
	h.state.Ack(h.path, records[0].Inode, records[0].End)
	h.stop()

	if err := os.Rename(h.path, h.path+".1"); err != nil {
		t.Fatal(err)
	}
	h.write(t, "in the new file\n")

	restartTailer(t, h, false)
	h.expect(t, "in the new file")
}

func TestStateSurvivesRestartOfTheProgram(t *testing.T) {
	dir := t.TempDir()
	state := LoadState(dir)
	state.Ack("/var/log/auth.log", 42, 1000)

	if err := state.Save(); err != nil {
		t.Fatal(err)
	}

	again := LoadState(dir)
	position, ok := again.Get("/var/log/auth.log")

	if !ok || position.Inode != 42 || position.Offset != 1000 {
		t.Fatalf("state not restored: %+v %v", position, ok)
	}

	// A position never moves backwards through Ack.
	again.Ack("/var/log/auth.log", 42, 500)
	position, _ = again.Get("/var/log/auth.log")

	if position.Offset != 1000 {
		t.Fatalf("offset went backwards: %d", position.Offset)
	}

	_ = fmt.Sprint()
}

func TestDamagedStateFileIsNotFatal(t *testing.T) {
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}

	state := LoadState(dir)

	if _, ok := state.Get("anything"); ok {
		t.Fatal("expected empty state")
	}
}
