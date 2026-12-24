package main

import (
	"flag"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jacktrace-dev/jacktrace/internal/capture"
)

func heard(kind capture.Kind, link bool, frames uint64, description string) capture.Heard {
	return capture.Heard{Adapter: capture.Adapter{Description: description, Kind: kind}, HadLink: link, Frames: frames, Counted: true}
}

func TestWhySilent(t *testing.T) {
	const i225 = "Intel(R) Ethernet Controller (3) I225-V"
	wiredDown := heard(capture.KindWired, false, 0, i225)
	wiredBusy := heard(capture.KindWired, true, 812, i225)
	wiredQuiet := heard(capture.KindWired, true, 0, i225)
	wifiUp := heard(capture.KindWiFi, true, 5000, "Intel(R) Wi-Fi 6E AX210 160MHz")
	vEthernet := heard(capture.KindOther, true, 40, "Hyper-V Virtual Ethernet Adapter")
	x710 := heard(capture.KindWired, true, 812, "Intel(R) Ethernet Converged Network Adapter X710-2")
	guest := heard(capture.KindWired, true, 812, "Microsoft Hyper-V Network Adapter")
	uncounted := capture.Heard{HadLink: true}

	const two = 2 * time.Minute
	tests := []struct {
		name     string
		heard    []capture.Heard
		listened time.Duration
		timeout  time.Duration
		brief    string
		says     []string
		never    string
	}{
		{"cable unplugged", []capture.Heard{wiredDown}, 20 * time.Second, two, "no cable link", []string{"The cable has no link.", "plugged in at both ends"}, "Wi-Fi"},
		{"cable unplugged, Hyper-V's own adapter always up", []capture.Heard{wiredDown, vEthernet}, 20 * time.Second, two, "no cable link", []string{"The cable has no link."}, "CDP"},
		{"cable unplugged, on Wi-Fi", []capture.Heard{wiredDown, wifiUp}, 20 * time.Second, two, "no cable link", []string{"This PC is on Wi-Fi, but JackTrace has to listen on the cable."}, "CDP"},
		{"laptop with no Ethernet", []capture.Heard{wifiUp, vEthernet}, two, two, "no wired adapter", []string{"no wired network adapter", "is on Wi-Fi", "USB network adapter"}, "CDP"},
		{"link but silence", []capture.Heard{wiredQuiet, wifiUp}, two, two, "link, but nothing arrived", []string{"nothing at all arrived on it in 2 minutes", "802.1X"}, "Wi-Fi"},
		{"virtual machine", []capture.Heard{guest}, two, two, "virtual machine", []string{"physical PC"}, "CDP and LLDP are turned off"},
		{"card that keeps LLDP", []capture.Heard{x710}, two, two, "network card may keep LLDP", []string{"700-series", "LLDP Agent"}, "turned off on that switch"},
		{"one suspect card of two isn't the answer", []capture.Heard{x710, wiredBusy}, two, two, "", []string{"Likely causes"}, "700-series"},
		{"asked for too little time", []capture.Heard{wiredBusy}, 30 * time.Second, 30 * time.Second, "listened too briefly", []string{"in 30s", "--timeout 2m"}, ""},
		{"traffic but no announcement", []capture.Heard{wiredBusy}, two + 300*time.Millisecond, two, "", []string{"The cable works, but no switch announced itself in 2 minutes. Likely causes:", "unmanaged switch"}, ""},
		{"Windows won't say", []capture.Heard{uncounted}, two, two, "", []string{"No switch announced itself in 2 minutes. Likely causes:"}, "The cable works"},
		{"no readings", nil, two, two, "", []string{"No switch announced itself in 2 minutes. Likely causes:"}, "no wired"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := whySilent(tt.heard, false, tt.listened, tt.timeout)
			if got.brief != tt.brief {
				t.Errorf("brief = %q, want %q", got.brief, tt.brief)
			}
			for _, s := range tt.says {
				if !strings.Contains(got.full, s) {
					t.Errorf("missing %q in:\n%s", s, got.full)
				}
			}
			if tt.never != "" && strings.Contains(got.full, tt.never) {
				t.Errorf("shouldn't mention %q:\n%s", tt.never, got.full)
			}
		})
	}
}

func TestWhySilentWithAChosenAdapter(t *testing.T) {
	got := whySilent([]capture.Heard{heard(capture.KindWiFi, true, 9, "Wi-Fi")}, true, time.Minute, 2*time.Minute)
	if got.brief != "not a wired adapter" || !strings.Contains(got.full, "without --adapter") {
		t.Errorf("got %+v; the PC may well have a wired adapter that --adapter left out", got)
	}
}

func TestGiven(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want bool
	}{{nil, false}, {[]string{"-v"}, false}, {[]string{"--timeout", "2m"}, true}} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Duration("timeout", 2*time.Minute, "")
		fs.Bool("v", false, "")
		if err := fs.Parse(tt.args); err != nil {
			t.Fatal(err)
		}
		if got := given(fs, "timeout"); got != tt.want {
			t.Errorf("given(%v) = %v, want %v", tt.args, got, tt.want)
		}
	}
}

func TestUpLabels(t *testing.T) {
	eth := capture.Adapter{Name: "Ethernet", Description: "Realtek PCIe GbE", Kind: capture.KindWired, Up: true}
	eth2 := capture.Adapter{Name: "Ethernet 2", Description: "USB LAN", Kind: capture.KindWired, Up: true}
	down := capture.Adapter{Name: "Ethernet 3", Description: "Dock", Kind: capture.KindWired}
	wifi := capture.Adapter{Name: "Wi-Fi", Description: "AX210", Kind: capture.KindWiFi, Up: true}
	hyperV := capture.Adapter{Name: "vEthernet (Default Switch)", Description: "Host vNic", Kind: capture.KindOther, Up: true}
	for _, tt := range []struct {
		name string
		in   []capture.Adapter
		want string
	}{
		{"the wired one, not Hyper-V's", []capture.Adapter{hyperV, eth, wifi}, "Ethernet (Realtek PCIe GbE)"},
		{"two wired", []capture.Adapter{hyperV, eth, eth2, down}, "Ethernet|Ethernet 2"},
		{"no cable: whatever has a link", []capture.Adapter{hyperV, down}, "vEthernet (Default Switch) (Host vNic)"},
		{"nothing up", []capture.Adapter{down}, "Ethernet 3 (Dock)"},
	} {
		if got := strings.Join(upLabels(tt.in), "|"); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
