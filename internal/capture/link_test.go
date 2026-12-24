package capture

import (
	"context"
	"testing"
	"time"

	"github.com/jacktrace-dev/jacktrace/internal/discovery"
	tf "github.com/jacktrace-dev/jacktrace/internal/testframes"
)

// links scripts what Windows says about each adapter, by interface index and reading.
type links struct {
	reads map[int]int
	say   func(ifIndex, read int) (Link, bool)
}

func (l *links) look(i int) (Link, bool) {
	if l.reads == nil {
		l.reads = map[int]int{}
	}
	l.reads[i]++
	return l.say(i, l.reads[i])
}

func captureWithLinks(t *testing.T, f *fakePktmon, timeout, noCable time.Duration, say func(ifIndex, read int) (Link, bool)) ([]discovery.Neighbor, []Heard, time.Duration) {
	t.Helper()
	o := opts(f, timeout, Settled, t)
	o.NoCableAfter = noCable
	o.lookup = func(i int) (string, bool, bool) { return "", false, true }
	o.link = (&links{say: say}).look
	var saw []Heard
	ends := 0
	o.OnEnd = func(hs []Heard) { saw = hs; ends++ }
	began := time.Now()
	got, err := Capture(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if ends != 1 {
		t.Errorf("OnEnd called %d times, want 1", ends)
	}
	if f.count("stop") != f.count("start --capture") || f.calls[len(f.calls)-1] != "filter remove" {
		t.Errorf("not cleaned up: %v", f.calls)
	}
	return got, saw, time.Since(began)
}

// Adapter 7 is the wired card in listJSON, 9 the Wi-Fi card.
func TestStopsEarlyWithNoCable(t *testing.T) {
	_, saw, took := captureWithLinks(t, &fakePktmon{}, 10*time.Second, 20*time.Millisecond, func(i, _ int) (Link, bool) {
		if i == 9 {
			return Link{Kind: KindWiFi, Up: true, Received: 50}, true
		}
		return Link{Kind: KindWired}, true
	})
	if took > 5*time.Second {
		t.Errorf("listened %v to an unplugged cable", took)
	}
	if len(saw) != 2 || saw[0].Kind != KindWired || saw[0].HadLink || saw[1].Kind != KindWiFi || !saw[1].HadLink {
		t.Errorf("saw %+v", saw)
	}
}

func TestKeepsListeningWhenItShould(t *testing.T) {
	const timeout, noCable = 60 * time.Millisecond, 10 * time.Millisecond
	tests := []struct {
		name string
		say  func(i, read int) (Link, bool)
	}{
		{"plugged in late", func(i, read int) (Link, bool) { return Link{Kind: KindWired, Up: read > 2}, true }},
		{"link dropped after coming up", func(i, read int) (Link, bool) { return Link{Kind: KindWired, Up: read == 1}, true }},
		{"Windows can't name the adapter", func(i, read int) (Link, bool) { return Link{}, false }},
		{"no wired adapter known", func(i, read int) (Link, bool) { return Link{Kind: KindOther, Up: true}, true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, took := captureWithLinks(t, &fakePktmon{}, timeout, noCable, tt.say); took < timeout {
				t.Errorf("gave up after %v, want the full %v", took, timeout)
			}
		})
	}
	t.Run("not asked to stop early", func(t *testing.T) {
		if _, _, took := captureWithLinks(t, &fakePktmon{}, timeout, 0, func(int, int) (Link, bool) { return Link{Kind: KindWired}, true }); took < timeout {
			t.Errorf("gave up after %v, want the full %v", took, timeout)
		}
	})
}

func TestCountsFramesWhileListening(t *testing.T) {
	_, saw, _ := captureWithLinks(t, &fakePktmon{}, 20*time.Millisecond, 0, func(i, read int) (Link, bool) {
		if i == 9 && read > 1 {
			return Link{Kind: KindWiFi, Received: 3}, true // the counter restarted below its first reading
		}
		return Link{Kind: KindWired, Up: true, Received: 1000 + uint64(min(read, 5))}, true
	})
	if !saw[0].Counted || saw[0].Frames == 0 || saw[0].Frames > 4 {
		t.Errorf("wired: %+v, want only the frames that arrived while listening", saw[0])
	}
	if saw[1].Counted {
		t.Errorf("restarted counter still trusted: %+v", saw[1])
	}
}

func TestLinkReadingsDontDelayAnAnswer(t *testing.T) {
	// Even if Windows insists the cable is out, an announcement is an announcement.
	f := &fakePktmon{delay: 1, frames: map[int]map[int][][]byte{1: {118: {tf.AccessPortLLDP(), tf.AccessPortCDP()}}}}
	got, _, _ := captureWithLinks(t, f, 5*time.Second, time.Second, func(int, int) (Link, bool) { return Link{Kind: KindWired}, true })
	if len(got) != 2 {
		t.Errorf("got %+v, want both announcements", got)
	}
}
