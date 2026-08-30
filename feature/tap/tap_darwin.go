// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package tap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
)

// Darwin does not provide a native TAP device. A paired set of feth
// interfaces gives the host an Ethernet interface and gives this process a
// private peer on which to capture and inject complete Ethernet frames.
//
// BPF reads can return many records at once, so they map well to wireguard-go's
// vector interface. AF_NDRV is used for injection: unlike a BPF write it is not
// subject to BPF's small injected-frame limit.

const (
	darwinLayer2MTU    = 1230
	darwinBPFBufferLen = 128 << 10
	darwinBPFAlignment = 4
	darwinEthernetLen  = 14
)

var darwinCreateMu sync.Mutex

func init() {
	tstun.CreateTAP.Set(createTAPDarwin)
}

type ownedFeth struct {
	name     string
	index    int
	hardware net.HardwareAddr
}

type darwinTAPDevice struct {
	logf logger.Logf

	name string
	peer string
	mtu  int

	bpfFile *os.File
	ndrvFD  int
	events  chan tun.Event

	readBuffer []byte
	readPos    int
	readEnd    int

	hostOwned ownedFeth
	peerOwned ownedFeth

	writeMu    sync.Mutex
	ndrvClosed bool // guarded by writeMu
	closeOnce  sync.Once
}

var (
	_ tun.Device    = (*darwinTAPDevice)(nil)
	_ tstun.SetIPer = (*darwinTAPDevice)(nil)
)

func createTAPDarwin(logf logger.Logf, tapName, bridgeName string) (_ tun.Device, retErr error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("Darwin Layer-2 mode requires root")
	}
	if bridgeName != "" {
		return nil, errors.New("attaching a Darwin feth endpoint to a bridge is not yet supported")
	}
	hostName, peerName, err := darwinFethNames(tapName)
	if err != nil {
		return nil, err
	}

	darwinCreateMu.Lock()
	defer darwinCreateMu.Unlock()

	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listing interfaces before feth creation: %w", err)
	}
	for _, iface := range interfaces {
		if iface.Name == hostName || iface.Name == peerName {
			name := iface.Name
			return nil, fmt.Errorf("refusing to replace existing interface %q", name)
		}
	}

	d := &darwinTAPDevice{
		logf:   logf,
		name:   hostName,
		peer:   peerName,
		mtu:    darwinLayer2MTU,
		ndrvFD: -1,
		events: make(chan tun.Event),
	}
	defer func() {
		if retErr != nil {
			if err := d.closeResourcesCreateLocked(); err != nil {
				logf("cleaning up failed Darwin TAP creation: %v", err)
			}
		}
	}()

	if err := runDarwinIfconfig(peerName, "create"); err != nil {
		return nil, err
	}
	d.peerOwned, err = recordOwnedFeth(peerName)
	if err != nil {
		// Prefer leaking an un-fingerprinted interface over deleting a name
		// that an external root process could have replaced in this window.
		return nil, err
	}
	if err := runDarwinIfconfig(hostName, "create"); err != nil {
		return nil, err
	}
	d.hostOwned, err = recordOwnedFeth(hostName)
	if err != nil {
		// As above, cleanup only claims interfaces whose identity was recorded.
		return nil, err
	}
	if err := runDarwinIfconfig(peerName, "peer", hostName); err != nil {
		return nil, err
	}
	mtu := strconv.Itoa(d.mtu)
	if err := runDarwinIfconfig(peerName, "mtu", mtu, "up"); err != nil {
		return nil, err
	}
	if err := runDarwinIfconfig(hostName, "mtu", mtu, "up"); err != nil {
		return nil, err
	}
	// Refresh the ownership fingerprints now that both interfaces are up and
	// have their final link-layer addresses.
	peerOwned, err := refreshOwnedFeth(d.peerOwned)
	if err != nil {
		return nil, err
	}
	hostOwned, err := refreshOwnedFeth(d.hostOwned)
	if err != nil {
		return nil, err
	}
	d.peerOwned, d.hostOwned = peerOwned, hostOwned

	d.ndrvFD, err = openNDRV(peerName)
	if err != nil {
		return nil, err
	}
	d.bpfFile, d.readBuffer, err = openDarwinBPF(peerName)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func darwinFethNames(tapName string) (host, peer string, err error) {
	suffix, ok := strings.CutPrefix(tapName, "feth")
	if !ok || suffix == "" {
		return "", "", errors.New("Darwin TAP name must be feth100 through feth4999")
	}
	n, err := strconv.Atoi(suffix)
	if err != nil || n < 100 || n > 4999 || strconv.Itoa(n) != suffix {
		return "", "", errors.New("Darwin TAP name must be feth100 through feth4999")
	}
	return tapName, "feth" + strconv.Itoa(n+5000), nil
}

func runDarwinIfconfig(name string, args ...string) error {
	cmdArgs := make([]string, 0, 1+len(args))
	cmdArgs = append(cmdArgs, name)
	cmdArgs = append(cmdArgs, args...)
	out, err := exec.Command("/sbin/ifconfig", cmdArgs...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("ifconfig %s: %w: %s", name, err, msg)
		}
		return fmt.Errorf("ifconfig %s: %w", name, err)
	}
	return nil
}

func recordOwnedFeth(name string) (ownedFeth, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return ownedFeth{}, fmt.Errorf("looking up newly created interface %q: %w", name, err)
	}
	return ownedFeth{
		name:     name,
		index:    iface.Index,
		hardware: bytes.Clone(iface.HardwareAddr),
	}, nil
}

func refreshOwnedFeth(old ownedFeth) (ownedFeth, error) {
	cur, err := recordOwnedFeth(old.name)
	if err != nil {
		return ownedFeth{}, err
	}
	if cur.index != old.index {
		return ownedFeth{}, fmt.Errorf("interface %q was replaced during creation", old.name)
	}
	return cur, nil
}

func (o ownedFeth) stillOwned() bool {
	if o.name == "" {
		return false
	}
	iface, err := net.InterfaceByName(o.name)
	if err != nil {
		return false
	}
	if iface.Index != o.index {
		return false
	}
	return len(o.hardware) == 0 || bytes.Equal(iface.HardwareAddr, o.hardware)
}

func (d *darwinTAPDevice) destroyOwned(o ownedFeth) error {
	if !o.stillOwned() {
		return nil
	}
	if err := runDarwinIfconfig(o.name, "destroy"); err != nil {
		return err
	}
	return nil
}

// rawSockaddrNDRV is Darwin's sockaddr_ndrv. x/sys exposes AF_NDRV but does
// not currently expose a Sockaddr implementation for it.
type rawSockaddrNDRV struct {
	Len    uint8
	Family uint8
	Name   [unix.IFNAMSIZ]byte
}

func openNDRV(ifName string) (int, error) {
	fd, err := unix.Socket(unix.AF_NDRV, unix.SOCK_RAW, 0)
	if err != nil {
		return -1, fmt.Errorf("opening AF_NDRV socket: %w", err)
	}
	unix.CloseOnExec(fd)
	ok := false
	defer func() {
		if !ok {
			unix.Close(fd)
		}
	}()

	var sa rawSockaddrNDRV
	if got, want := unsafe.Sizeof(sa), uintptr(2+unix.IFNAMSIZ); got != want {
		return -1, fmt.Errorf("unexpected sockaddr_ndrv size %d, want %d", got, want)
	}
	if len(ifName) >= len(sa.Name) {
		return -1, fmt.Errorf("AF_NDRV interface name %q is too long", ifName)
	}
	sa.Len = uint8(unsafe.Sizeof(sa))
	sa.Family = unix.AF_NDRV
	copy(sa.Name[:], ifName)
	for _, op := range []struct {
		name string
		trap uintptr
	}{
		{"bind", unix.SYS_BIND},
		{"connect", unix.SYS_CONNECT},
	} {
		_, _, errno := syscall.RawSyscall(op.trap, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa))
		runtime.KeepAlive(&sa)
		if errno != 0 {
			return -1, fmt.Errorf("%s AF_NDRV socket to %q: %w", op.name, ifName, errno)
		}
	}
	ok = true
	return fd, nil
}

func openDarwinBPF(ifName string) (_ *os.File, _ []byte, retErr error) {
	fd := -1
	var path string
	var lastErr error
	for i := 0; i < 1024; i++ {
		path = "/dev/bpf" + strconv.Itoa(i)
		var err error
		fd, err = unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err == nil {
			break
		}
		lastErr = err
		if !errors.Is(err, syscall.EBUSY) && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("opening %s: %w", path, err)
		}
	}
	if fd < 0 {
		return nil, nil, fmt.Errorf("opening a BPF device: %w", lastErr)
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		unix.Close(fd)
		return nil, nil, errors.New("wrapping BPF file descriptor")
	}
	defer func() {
		if retErr != nil {
			file.Close()
		}
	}()

	if err := unix.IoctlSetPointerInt(fd, unix.BIOCSBLEN, darwinBPFBufferLen); err != nil {
		return nil, nil, fmt.Errorf("setting BPF buffer length: %w", err)
	}
	bufferLen, err := unix.IoctlGetInt(fd, unix.BIOCGBLEN)
	if err != nil {
		return nil, nil, fmt.Errorf("getting BPF buffer length: %w", err)
	}
	if bufferLen < unix.SizeofBpfHdr || bufferLen > 1<<20 {
		return nil, nil, fmt.Errorf("invalid BPF buffer length %d", bufferLen)
	}
	if unix.SizeofBpfHdr != 20 {
		return nil, nil, fmt.Errorf("unsupported Darwin BPF header size %d", unix.SizeofBpfHdr)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCIMMEDIATE, 1); err != nil {
		return nil, nil, fmt.Errorf("enabling immediate BPF reads: %w", err)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCSSEESENT, 0); err != nil {
		return nil, nil, fmt.Errorf("disabling BPF sent-packet capture: %w", err)
	}
	if err := setBPFInterface(fd, ifName); err != nil {
		return nil, nil, err
	}
	dataLinkType, err := unix.IoctlGetInt(fd, unix.BIOCGDLT)
	if err != nil {
		return nil, nil, fmt.Errorf("getting BPF data-link type: %w", err)
	}
	if dataLinkType != unix.DLT_EN10MB {
		return nil, nil, fmt.Errorf("BPF on %q has data-link type %d, want Ethernet", ifName, dataLinkType)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCPROMISC, 1); err != nil {
		return nil, nil, fmt.Errorf("enabling BPF promiscuous mode: %w", err)
	}
	return file, make([]byte, bufferLen), nil
}

func setBPFInterface(fd int, ifName string) error {
	// BIOCSETIF takes a 32-byte Darwin ifreq. Only ifr_name is relevant.
	var ifreq [32]byte
	if len(ifName) >= unix.IFNAMSIZ {
		return fmt.Errorf("BPF interface name %q is too long", ifName)
	}
	copy(ifreq[:unix.IFNAMSIZ], ifName)
	_, _, errno := syscall.RawSyscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.BIOCSETIF), uintptr(unsafe.Pointer(&ifreq[0])))
	runtime.KeepAlive(&ifreq)
	if errno != 0 {
		return fmt.Errorf("attaching BPF to %q: %w", ifName, errno)
	}
	return nil
}

func (d *darwinTAPDevice) File() *os.File { return d.bpfFile }

func (d *darwinTAPDevice) Name() (string, error) { return d.name, nil }

func (d *darwinTAPDevice) MTU() (int, error) {
	iface, err := net.InterfaceByName(d.name)
	if err != nil {
		return 0, err
	}
	return iface.MTU, nil
}

func (d *darwinTAPDevice) Events() <-chan tun.Event { return d.events }

func (d *darwinTAPDevice) BatchSize() int { return conn.IdealBatchSize }

func (d *darwinTAPDevice) SetIP(ipv4, ipv6 netip.Addr) error { return nil }

func (d *darwinTAPDevice) ReadEthernet(buffs [][]byte, sizes []int, offset int) (int, error) {
	limit := min(len(buffs), len(sizes))
	if limit == 0 {
		return 0, nil
	}
	for {
		n := 0
		for n < limit && d.readPos < d.readEnd {
			if d.readEnd-d.readPos < unix.SizeofBpfHdr {
				d.readPos = d.readEnd
				break
			}
			record := d.readBuffer[d.readPos:d.readEnd]
			capLen := int(binary.NativeEndian.Uint32(record[8:12]))
			hdrLen := int(binary.NativeEndian.Uint16(record[16:18]))
			if hdrLen < unix.SizeofBpfHdr || capLen < 0 || hdrLen > len(record) || capLen > len(record)-hdrLen {
				d.readPos = d.readEnd
				return n, errors.New("malformed BPF record")
			}
			next := d.readPos + bpfWordAlign(hdrLen+capLen)
			if next > d.readEnd {
				d.readPos = d.readEnd
				return n, errors.New("truncated BPF record")
			}
			frame := record[hdrLen : hdrLen+capLen]
			d.readPos = next
			if len(frame) == 0 {
				continue
			}
			if offset < 0 || offset > len(buffs[n]) || len(frame) > len(buffs[n])-offset {
				return n, io.ErrShortBuffer
			}
			sizes[n] = copy(buffs[n][offset:], frame)
			n++
		}
		if n != 0 {
			return n, nil
		}
		d.readPos, d.readEnd = 0, 0
		nread, err := d.bpfFile.Read(d.readBuffer)
		if err != nil {
			return 0, err
		}
		if nread == 0 {
			continue
		}
		d.readEnd = nread
	}
}

func bpfWordAlign(n int) int {
	return (n + darwinBPFAlignment - 1) &^ (darwinBPFAlignment - 1)
}

// Read is present to satisfy tun.Device. WrapTAP uses ReadEthernet instead.
func (d *darwinTAPDevice) Read(buffs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.ReadEthernet(buffs, sizes, offset)
	if err != nil {
		return n, err
	}
	out := 0
	for i := 0; i < n; i++ {
		frame := buffs[i][offset : offset+sizes[i]]
		l3off, etherType, ok := darwinEthernetNetworkOffset(frame)
		if !ok || (etherType != 0x0800 && etherType != 0x86dd) {
			continue
		}
		copy(buffs[out][offset:], frame[l3off:])
		sizes[out] = len(frame) - l3off
		out++
	}
	return out, nil
}

func darwinEthernetNetworkOffset(frame []byte) (offset int, etherType uint16, ok bool) {
	if len(frame) < darwinEthernetLen {
		return 0, 0, false
	}
	offset = darwinEthernetLen
	etherType = binary.BigEndian.Uint16(frame[12:14])
	for etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100 {
		if len(frame) < offset+4 {
			return 0, 0, false
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	return offset, etherType, true
}

func (d *darwinTAPDevice) WriteEthernet(frame []byte) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return d.writeEthernetUnlocked(frame)
}

func (d *darwinTAPDevice) writeEthernetUnlocked(frame []byte) (int, error) {
	if d.ndrvClosed {
		return 0, net.ErrClosed
	}
	if len(frame) < darwinEthernetLen {
		return 0, errors.New("short Ethernet frame")
	}
	if len(frame) > d.mtu+22 {
		return 0, unix.EMSGSIZE
	}
	n, err := unix.Write(d.ndrvFD, frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (d *darwinTAPDevice) WriteEthernetBatch(frames [][]byte) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	for i, frame := range frames {
		if _, err := d.writeEthernetUnlocked(frame); err != nil {
			return i, err
		}
	}
	return len(frames), nil
}

// Write is present to satisfy tun.Device. Ordinary IP packets are wrapped in
// an Ethernet header for the host-facing feth. Layer-2 envelopes take the
// allocation-free WriteEthernetBatch path instead.
func (d *darwinTAPDevice) Write(buffs [][]byte, offset int) (int, error) {
	iface, err := net.InterfaceByName(d.name)
	if err != nil {
		return 0, err
	}
	if len(iface.HardwareAddr) != 6 {
		return 0, errors.New("Darwin feth has no Ethernet address")
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if d.ndrvClosed {
		return 0, net.ErrClosed
	}
	for i, buf := range buffs {
		if offset < 0 || offset >= len(buf) {
			return i, io.ErrShortBuffer
		}
		var etherType uint16
		switch buf[offset] >> 4 {
		case 4:
			etherType = 0x0800
		case 6:
			etherType = 0x86dd
		default:
			return i, unix.EAFNOSUPPORT
		}
		var header [darwinEthernetLen]byte
		copy(header[:6], iface.HardwareAddr)
		copy(header[6:12], []byte{0x02, 'T', 'S', 'L', '2', 0x01})
		binary.BigEndian.PutUint16(header[12:14], etherType)
		n, err := unix.Writev(d.ndrvFD, [][]byte{header[:], buf[offset:]})
		if err != nil {
			return i, err
		}
		if n != len(header)+len(buf)-offset {
			return i, io.ErrShortWrite
		}
	}
	return len(buffs), nil
}

func (d *darwinTAPDevice) Close() error {
	var retErr error
	d.closeOnce.Do(func() {
		close(d.events)
		retErr = d.closeResources()
	})
	return retErr
}

func (d *darwinTAPDevice) closeResources() error {
	// Close the pollable BPF descriptor before waiting for the create mutex so
	// any blocked ReadEthernet call is evicted immediately.
	errs := d.closeDescriptors()
	darwinCreateMu.Lock()
	errs = append(errs, d.destroyOwned(d.peerOwned), d.destroyOwned(d.hostOwned))
	darwinCreateMu.Unlock()
	return errors.Join(errs...)
}

// closeResourcesCreateLocked closes device resources and removes owned feth
// interfaces. darwinCreateMu must be held so cleanup cannot race another
// instance claiming the same names.
func (d *darwinTAPDevice) closeResourcesCreateLocked() error {
	errs := d.closeDescriptors()
	errs = append(errs, d.destroyOwned(d.peerOwned), d.destroyOwned(d.hostOwned))
	return errors.Join(errs...)
}

func (d *darwinTAPDevice) closeDescriptors() []error {
	var errs []error
	// Keep the BPF field immutable after publication. ReadEthernet may be
	// concurrently blocked when Close runs; closing the underlying descriptor
	// wakes it without racing on the field.
	if d.bpfFile != nil {
		errs = append(errs, d.bpfFile.Close())
	}
	d.writeMu.Lock()
	if d.ndrvFD >= 0 {
		errs = append(errs, unix.Close(d.ndrvFD))
	}
	d.ndrvClosed = true
	d.writeMu.Unlock()
	return errs
}
