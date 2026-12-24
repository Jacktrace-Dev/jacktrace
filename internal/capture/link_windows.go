package capture

import (
	"syscall"
	"unsafe"
)

var procGetIfEntry2 = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetIfEntry2")

// ifRow2 is Windows' MIB_IF_ROW2 (netioapi.h).
type ifRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               [16]byte
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGuid                 [16]byte
	ConnectionType              uint32
	_                           uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	_                           [15]uint64 // the remaining counters, unused
}

// The build fails here if the layout ever stops matching Windows' 1352-byte structure.
var _ = [1]struct{}{}[unsafe.Sizeof(ifRow2{})-1352]

const (
	ifTypeEthernet    = 6
	ifTypeWiFi        = 71
	mediumWirelessLAN = 1
	mediumNative80211 = 9
	mediumBluetooth   = 10
	flagHardware      = 1 << 0
	operStatusUp      = 1
	mediaConnected    = 1
	errorSuccess      = 0
)

// systemLink asks Windows about one adapter. It needs no admin rights and changes nothing.
func systemLink(ifIndex int) (Link, bool) {
	if ifIndex <= 0 || procGetIfEntry2.Find() != nil {
		return Link{}, false
	}
	row := ifRow2{InterfaceIndex: uint32(ifIndex)}
	if r, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&row))); r != errorSuccess {
		return Link{}, false
	}
	l := Link{
		Up:       row.OperStatus == operStatusUp && row.MediaConnectState == mediaConnected,
		Received: row.InUcastPkts + row.InNUcastPkts,
		Kind:     KindOther,
	}
	switch m := row.PhysicalMediumType; {
	case row.Type == ifTypeWiFi || m == mediumWirelessLAN || m == mediumNative80211:
		l.Kind = KindWiFi
	case row.Type == ifTypeEthernet && m != mediumBluetooth && row.InterfaceAndOperStatusFlags&flagHardware != 0:
		l.Kind = KindWired
	}
	return l, true
}
