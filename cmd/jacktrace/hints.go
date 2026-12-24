package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/jacktrace-dev/jacktrace/internal/capture"
)

// noCableAfter is how long JackTrace waits for a link before it stops and says so. A normal link
// comes up in a few seconds; this leaves time to start JackTrace first and plug in second.
const noCableAfter = 20 * time.Second

// cdpInterval is how often switches send CDP by default. Listening for less can miss it.
const cdpInterval = 60 * time.Second

// silence explains why no switch was heard: brief goes in a walk file's note, full is for people.
type silence struct{ brief, full string }

// whySilent picks the likeliest reason nothing was heard, from what each adapter saw. The checks
// run from the most certain to the least: no cable, nothing arriving, something in the way.
// chosen means the user picked the adapters with --adapter.
func whySilent(heard []capture.Heard, chosen bool, listened, timeout time.Duration) silence {
	var wired, linked []capture.Heard
	wifi := false
	for _, h := range heard {
		switch {
		case h.Wired():
			wired = append(wired, h)
			if h.HadLink {
				linked = append(linked, h)
			}
		case h.Kind == capture.KindWiFi && h.HadLink:
			wifi = true
		}
	}

	onlyWiFi := ""
	if wifi {
		onlyWiFi = " This PC is on Wi-Fi, but JackTrace has to listen on the cable."
	}
	switch {
	case len(heard) == 0: // no readings at all: fall through to the general answer
	case len(wired) == 0 && chosen:
		return silence{"not a wired adapter", "The adapter picked with --adapter isn't a wired one, so no jack can be plugged into it.\n" +
			"Run JackTrace without --adapter to listen on every adapter."}
	case len(wired) == 0:
		return silence{"no wired adapter", "This PC has no wired network adapter to listen on." + onlyWiFi + "\n" +
			"Plug in a USB network adapter or a dock, connect it to the jack, and run JackTrace again."}
	case len(linked) == 0:
		return silence{"no cable link", "The cable has no link." + onlyWiFi + "\n" +
			"Check that it's plugged in at both ends. If it is, the jack may not be patched to a switch, or the switch port may be off."}
	}

	if all(linked, func(h capture.Heard) bool { return h.Counted && h.Frames == 0 }) {
		return silence{"link, but nothing arrived", fmt.Sprintf("The cable has a link, but nothing at all arrived on it in %s.\n"+
			"The switch port may be blocked (802.1X or port security), or the device at the other end may be idle. Try a jack you know works to compare.", human(listened))}
	}
	if all(linked, virtualMachine) {
		return silence{"virtual machine", "This looks like a virtual machine. Its host's virtual switch usually keeps CDP and LLDP to itself.\n" +
			"Run JackTrace on the physical PC instead."}
	}
	if all(linked, keepsLLDP) {
		return silence{"network card may keep LLDP", "This PC's Intel 700-series network card can answer LLDP in its own firmware and never pass it to Windows.\n" +
			"Try another network adapter, or turn off \"LLDP Agent\" for the card in the PC's UEFI setup."}
	}
	if timeout < cdpInterval {
		return silence{"listened too briefly", fmt.Sprintf("No switch announced itself in %s, but Cisco switches only send CDP once a minute.\n"+
			"Run JackTrace again with --timeout 2m.", human(listened))}
	}

	first := fmt.Sprintf("No switch announced itself in %s.", human(listened))
	if arrived(linked) {
		first = fmt.Sprintf("The cable works, but no switch announced itself in %s.", human(listened))
	}
	return silence{"", first + " Likely causes:\n" +
		"  • CDP and LLDP are turned off on that switch or port\n" +
		"  • an unmanaged switch, hub or phone sits between this jack and the switch\n" +
		"  • the jack goes to a router or home mesh unit that doesn't announce itself"}
}

func all(hs []capture.Heard, is func(capture.Heard) bool) bool {
	for _, h := range hs {
		if !is(h) {
			return false
		}
	}
	return len(hs) > 0
}

// arrived reports whether any ordinary traffic was counted.
func arrived(hs []capture.Heard) bool {
	for _, h := range hs {
		if h.Counted && h.Frames > 0 {
			return true
		}
	}
	return false
}

// virtualMachine recognises the network cards hypervisors give their guests. The host's own
// "vEthernet" adapters are named differently and aren't wired adapters.
func virtualMachine(h capture.Heard) bool {
	return describes(h, "Microsoft Hyper-V Network Adapter", "vmxnet3", "VirtIO")
}

// keepsLLDP recognises Intel's 700 series, whose firmware has its own LLDP agent.
func keepsLLDP(h capture.Heard) bool {
	return describes(h, "X710", "XL710", "XXV710", "X722")
}

func describes(h capture.Heard, names ...string) bool {
	d := strings.ToLower(h.Description)
	for _, n := range names {
		if strings.Contains(d, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// human renders 2m as "2 minutes", and rounds anything else to whole seconds ("45s", "1m30s").
func human(d time.Duration) string {
	if d >= time.Second {
		d = d.Round(time.Second)
	}
	switch {
	case d == time.Minute:
		return "1 minute"
	case d > 0 && d%time.Minute == 0:
		return fmt.Sprintf("%d minutes", d/time.Minute)
	}
	return d.String()
}
