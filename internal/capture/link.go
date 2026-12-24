package capture

import "time"

// Kind is what sort of adapter Windows says this is.
type Kind int

const (
	KindUnknown Kind = iota // Windows wouldn't say; treat it like a wired one
	KindWired               // a real Ethernet card, dock or USB adapter
	KindWiFi
	KindOther // virtual, Bluetooth, mobile broadband: nothing you can plug into a jack
)

func (k Kind) String() string {
	return [...]string{"unknown", "wired", "Wi-Fi", "other"}[k]
}

// Link is one adapter's connection as Windows sees it, apart from pktmon.
type Link struct {
	Kind     Kind
	Up       bool
	Received uint64 // frames of any kind since the adapter started
}

// Heard is what one adapter saw while JackTrace was listening. It explains a silent jack.
type Heard struct {
	Adapter
	HadLink bool // the link was up at some point while listening
	// Frames counts everything that arrived while listening, not just announcements.
	// It only means something when Counted is true.
	Frames  uint64
	Counted bool
}

// Wired reports whether a jack could be plugged into this adapter.
func (a Adapter) Wired() bool { return a.Kind == KindWired || a.Kind == KindUnknown }

// linkLookup returns an adapter's Link; ok is false when Windows can't say.
type linkLookup func(ifIndex int) (l Link, ok bool)

// linkWatch follows each adapter's link while a capture runs.
type linkWatch struct {
	look  linkLookup
	first map[int]uint64 // frames received when listening started, by ComponentID
	seen  []Heard
}

// newLinkWatch takes the first reading, and fills in each adapter's Kind.
func newLinkWatch(look linkLookup, adapters []Adapter) *linkWatch {
	w := &linkWatch{look: look, first: map[int]uint64{}}
	for i := range adapters {
		a := &adapters[i]
		l, ok := look(a.IfIndex)
		if ok {
			a.Kind = l.Kind
			w.first[a.ComponentID] = l.Received
		}
		h := Heard{Adapter: *a, HadLink: a.Up || l.Up, Counted: ok}
		w.seen = append(w.seen, h)
	}
	return w
}

// update takes a fresh reading.
func (w *linkWatch) update() {
	for i := range w.seen {
		h := &w.seen[i]
		l, ok := w.look(h.IfIndex)
		if !ok {
			continue
		}
		h.Up = l.Up
		h.HadLink = h.HadLink || l.Up
		if from, known := w.first[h.ComponentID]; known && l.Received >= from {
			h.Frames = l.Received - from
		} else {
			h.Counted = false // the counter restarted, or there was no first reading
		}
	}
}

// noCable reports whether listening longer is pointless: there is a wired adapter, and none of
// them has had a link in all this time. If Windows can't name a wired adapter for certain, it
// says no and JackTrace listens for the full time.
func (w *linkWatch) noCable(listening, after time.Duration) bool {
	if after <= 0 || listening < after {
		return false
	}
	wired := false
	for _, h := range w.seen {
		if h.Kind == KindUnknown || (h.Kind == KindWired && h.HadLink) {
			return false
		}
		wired = wired || h.Kind == KindWired
	}
	return wired
}
