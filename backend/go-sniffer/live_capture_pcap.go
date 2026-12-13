//go:build libpcap

package main

import (
	"fmt"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

const liveCaptureSupported = true

func captureLive(interfaceName string, seconds int, filter string, maxPackets int) (captureResult, error) {
	if interfaceName == "" {
		var err error
		interfaceName, err = defaultCaptureInterface()
		if err != nil {
			return captureResult{}, err
		}
	}
	handle, err := pcap.OpenLive(interfaceName, 65535, true, time.Second)
	if err != nil {
		return captureResult{}, fmt.Errorf("open capture interface %q: %w", interfaceName, err)
	}
	defer handle.Close()
	if err := handle.SetBPFFilter(filter); err != nil {
		return captureResult{}, fmt.Errorf("set TCP capture filter: %w", err)
	}

	analyzer := newAnalyzer()
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	for packets := 0; time.Now().Before(deadline) && (maxPackets <= 0 || packets < maxPackets); packets++ {
		data, _, err := handle.ReadPacketData()
		if err != nil {
			if err == pcap.NextErrorTimeoutExpired {
				continue
			}
			return captureResult{}, fmt.Errorf("read captured packet: %w", err)
		}
		analyzer.feedPacket(gopacket.NewPacket(data, handle.LinkType(), gopacket.Default))
	}
	return captureResult{Packets: analyzer.packets, Flows: analyzer.results()}, nil
}

func defaultCaptureInterface() (string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return "", fmt.Errorf("list capture interfaces: %w", err)
	}
	for _, device := range devices {
		if device.Name == "any" {
			return device.Name, nil
		}
	}
	for _, device := range devices {
		for _, address := range device.Addresses {
			if address.IP != nil && !address.IP.IsLoopback() {
				return device.Name, nil
			}
		}
	}
	for _, device := range devices {
		if device.Name != "" {
			return device.Name, nil
		}
	}
	return "", fmt.Errorf("no packet-capture interfaces found")
}
