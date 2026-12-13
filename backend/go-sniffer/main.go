package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

const maxStreamBytes = 256 * 1024

type endpoint struct {
	address string
	port    uint16
}

type flowKey struct {
	source      endpoint
	destination endpoint
}

type tcpSegment struct {
	sequence uint32
	payload  []byte
}

type handshakeMessage struct {
	kind uint8
	body []byte
}

type helloInfo struct {
	Version uint16  `json:"version"`
	Cipher  uint16  `json:"cipher"`
	Group   *uint16 `json:"group"`
}

type clientHelloInfo struct {
	SNI       string   `json:"sni"`
	Ciphers   []uint16 `json:"ciphers"`
	Groups    []uint16 `json:"groups"`
	KeyShares []uint16 `json:"key_shares"`
	Versions  []uint16 `json:"versions"`
}

type certificateMetadata struct {
	Layer              string   `json:"layer"`
	Location           string   `json:"location"`
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	Serial             string   `json:"serial"`
	NotBefore          string   `json:"not_before"`
	NotAfter           string   `json:"not_after"`
	Expired            bool     `json:"expired"`
	DaysLeft           int      `json:"days_left"`
	KeyAlgorithm       *string  `json:"key_algorithm"`
	KeySize            *int     `json:"key_size"`
	Curve              *string  `json:"curve"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	SignatureHash      *string  `json:"signature_hash"`
	SelfSigned         bool     `json:"self_signed"`
	SANs               []string `json:"sans"`
}

type flowResult struct {
	Server              string                `json:"server"`
	Port                uint16                `json:"port"`
	Client              string                `json:"client"`
	SNI                 string                `json:"sni"`
	Hello               helloInfo             `json:"hello"`
	ClientHello         *clientHelloInfo      `json:"client_hello"`
	Group               *uint16               `json:"group"`
	Certs               [][]byte              `json:"certs"`
	CertificateMetadata []certificateMetadata `json:"certificate_metadata"`
}

type captureResult struct {
	Packets int          `json:"packets"`
	Flows   []flowResult `json:"flows"`
}

type analyzer struct {
	streams map[flowKey][]tcpSegment
	sizes   map[flowKey]int
	packets int
}

type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

func newAnalyzer() *analyzer {
	return &analyzer{
		streams: make(map[flowKey][]tcpSegment),
		sizes:   make(map[flowKey]int),
	}
}

func (a *analyzer) feedPacket(packet gopacket.Packet) {
	layer := packet.Layer(layers.LayerTypeTCP)
	if layer == nil {
		return
	}
	tcp, ok := layer.(*layers.TCP)
	if !ok || len(tcp.Payload) == 0 {
		return
	}

	var sourceIP, destinationIP net.IP
	switch network := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		sourceIP, destinationIP = network.SrcIP, network.DstIP
	case *layers.IPv6:
		sourceIP, destinationIP = network.SrcIP, network.DstIP
	default:
		return
	}

	key := flowKey{
		source:      endpoint{address: sourceIP.String(), port: uint16(tcp.SrcPort)},
		destination: endpoint{address: destinationIP.String(), port: uint16(tcp.DstPort)},
	}
	if a.sizes[key] >= maxStreamBytes {
		return
	}
	if len(a.streams[key]) == 0 {
		if tcp.Payload[0] != 22 || (len(tcp.Payload) > 1 && tcp.Payload[1] != 3) {
			a.sizes[key] = maxStreamBytes
			return
		}
	}

	payload := append([]byte(nil), tcp.Payload...)
	a.streams[key] = append(a.streams[key], tcpSegment{sequence: tcp.Seq, payload: payload})
	a.sizes[key] += len(payload)
	a.packets++
}

func assemble(segments []tcpSegment) []byte {
	if len(segments) == 0 {
		return nil
	}
	segments = append([]tcpSegment(nil), segments...)
	base := segments[0].sequence
	sort.SliceStable(segments, func(i, j int) bool {
		return int32(segments[i].sequence-base) < int32(segments[j].sequence-base)
	})
	base = segments[0].sequence
	buffer := make([]byte, 0)
	for _, segment := range segments {
		offset := int(int32(segment.sequence - base))
		if offset > len(buffer) {
			break
		}
		start := len(buffer) - offset
		if start < 0 {
			start = 0
		}
		if start < len(segment.payload) {
			buffer = append(buffer, segment.payload[start:]...)
		}
		if len(buffer) >= maxStreamBytes {
			return buffer[:maxStreamBytes]
		}
	}
	return buffer
}

func parseHandshakeRecords(stream []byte) []handshakeMessage {
	handshakeBytes := make([]byte, 0)
	for offset := 0; offset+5 <= len(stream); {
		if stream[offset] != 22 || stream[offset+1] != 3 {
			break
		}
		length := int(stream[offset+3])<<8 | int(stream[offset+4])
		if offset+5+length > len(stream) {
			break
		}
		handshakeBytes = append(handshakeBytes, stream[offset+5:offset+5+length]...)
		offset += 5 + length
	}

	messages := make([]handshakeMessage, 0)
	for offset := 0; offset+4 <= len(handshakeBytes); {
		length := int(handshakeBytes[offset+1])<<16 |
			int(handshakeBytes[offset+2])<<8 |
			int(handshakeBytes[offset+3])
		if offset+4+length > len(handshakeBytes) {
			break
		}
		messages = append(messages, handshakeMessage{
			kind: handshakeBytes[offset],
			body: append([]byte(nil), handshakeBytes[offset+4:offset+4+length]...),
		})
		offset += 4 + length
	}
	return messages
}

type cursor struct {
	data []byte
	pos  int
}

func (c *cursor) take(length int) ([]byte, bool) {
	if length < 0 || c.pos+length > len(c.data) {
		return nil, false
	}
	value := c.data[c.pos : c.pos+length]
	c.pos += length
	return value, true
}

func (c *cursor) u8() (uint8, bool) {
	value, ok := c.take(1)
	if !ok {
		return 0, false
	}
	return value[0], true
}

func (c *cursor) u16() (uint16, bool) {
	value, ok := c.take(2)
	if !ok {
		return 0, false
	}
	return uint16(value[0])<<8 | uint16(value[1]), true
}

func (c *cursor) u24() (int, bool) {
	value, ok := c.take(3)
	if !ok {
		return 0, false
	}
	return int(value[0])<<16 | int(value[1])<<8 | int(value[2]), true
}

func parseExtensions(c *cursor) (map[uint16][]byte, bool) {
	length, ok := c.u16()
	if !ok {
		return nil, false
	}
	data, ok := c.take(int(length))
	if !ok {
		return nil, false
	}
	extensions := make(map[uint16][]byte)
	ext := cursor{data: data}
	for ext.pos < len(ext.data) {
		kind, ok := ext.u16()
		if !ok {
			return nil, false
		}
		size, ok := ext.u16()
		if !ok {
			return nil, false
		}
		value, ok := ext.take(int(size))
		if !ok {
			return nil, false
		}
		extensions[kind] = value
	}
	return extensions, true
}

func parseClientHello(body []byte) (*clientHelloInfo, bool) {
	c := cursor{data: body}
	if _, ok := c.u16(); !ok {
		return nil, false
	}
	if _, ok := c.take(32); !ok {
		return nil, false
	}
	sessionLength, ok := c.u8()
	if !ok {
		return nil, false
	}
	if _, ok := c.take(int(sessionLength)); !ok {
		return nil, false
	}
	cipherLength, ok := c.u16()
	if !ok || cipherLength%2 != 0 {
		return nil, false
	}
	cipherData, ok := c.take(int(cipherLength))
	if !ok {
		return nil, false
	}
	compressionLength, ok := c.u8()
	if !ok {
		return nil, false
	}
	if _, ok := c.take(int(compressionLength)); !ok {
		return nil, false
	}

	info := &clientHelloInfo{
		Ciphers:   make([]uint16, 0),
		Groups:    make([]uint16, 0),
		KeyShares: make([]uint16, 0),
		Versions:  make([]uint16, 0),
	}
	for i := 0; i+1 < len(cipherData); i += 2 {
		cipher := uint16(cipherData[i])<<8 | uint16(cipherData[i+1])
		if !isGREASE(cipher) {
			info.Ciphers = append(info.Ciphers, cipher)
		}
	}
	if c.pos == len(c.data) {
		return info, true
	}
	extensions, ok := parseExtensions(&c)
	if !ok {
		return nil, false
	}
	if serverName, found := extensions[0]; found {
		info.SNI = parseSNI(serverName)
	}
	if groups, found := extensions[10]; found {
		info.Groups = parseU16Vector(groups, 2)
	}
	if shares, found := extensions[51]; found {
		info.KeyShares = parseKeyShares(shares)
	}
	if versions, found := extensions[43]; found && len(versions) > 0 {
		info.Versions = parseU16Vector(versions, 1)
	}
	return info, true
}

func parseServerHello(body []byte) (helloInfo, bool) {
	c := cursor{data: body}
	version, ok := c.u16()
	if !ok {
		return helloInfo{}, false
	}
	if _, ok := c.take(32); !ok {
		return helloInfo{}, false
	}
	sessionLength, ok := c.u8()
	if !ok {
		return helloInfo{}, false
	}
	if _, ok := c.take(int(sessionLength)); !ok {
		return helloInfo{}, false
	}
	cipher, ok := c.u16()
	if !ok {
		return helloInfo{}, false
	}
	if _, ok := c.u8(); !ok {
		return helloInfo{}, false
	}
	info := helloInfo{Version: version, Cipher: cipher}
	if c.pos == len(c.data) {
		return info, true
	}
	extensions, ok := parseExtensions(&c)
	if !ok {
		return helloInfo{}, false
	}
	if selectedVersion, found := extensions[43]; found && len(selectedVersion) >= 2 {
		info.Version = uint16(selectedVersion[0])<<8 | uint16(selectedVersion[1])
	}
	if share, found := extensions[51]; found && len(share) >= 2 {
		group := uint16(share[0])<<8 | uint16(share[1])
		info.Group = &group
	}
	return info, true
}

func parseSNI(extension []byte) string {
	c := cursor{data: extension}
	if _, ok := c.u16(); !ok {
		return ""
	}
	for c.pos < len(c.data) {
		nameType, ok := c.u8()
		if !ok {
			return ""
		}
		nameLength, ok := c.u16()
		if !ok {
			return ""
		}
		name, ok := c.take(int(nameLength))
		if !ok {
			return ""
		}
		if nameType == 0 {
			return string(name)
		}
	}
	return ""
}

func parseU16Vector(data []byte, prefixBytes int) []uint16 {
	if prefixBytes == 1 {
		if len(data) == 0 || int(data[0]) > len(data)-1 {
			return nil
		}
		data = data[1 : 1+int(data[0])]
	} else {
		if len(data) < 2 {
			return nil
		}
		length := int(data[0])<<8 | int(data[1])
		if length > len(data)-2 {
			return nil
		}
		data = data[2 : 2+length]
	}
	if len(data)%2 != 0 {
		return nil
	}
	values := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		value := uint16(data[i])<<8 | uint16(data[i+1])
		if !isGREASE(value) {
			values = append(values, value)
		}
	}
	return values
}

func parseKeyShares(data []byte) []uint16 {
	c := cursor{data: data}
	total, ok := c.u16()
	if !ok || int(total) > len(c.data)-c.pos {
		return nil
	}
	end := c.pos + int(total)
	shares := make([]uint16, 0)
	for c.pos < end {
		group, ok := c.u16()
		if !ok {
			return shares
		}
		size, ok := c.u16()
		if !ok {
			return shares
		}
		if _, ok := c.take(int(size)); !ok {
			return shares
		}
		if !isGREASE(group) {
			shares = append(shares, group)
		}
	}
	return shares
}

func parseCertificateList(body []byte, tls13 bool) [][]byte {
	offset := 0
	total, ok := readU24(body, offset)
	if !ok || total > len(body)-3 {
		if !tls13 || len(body) == 0 {
			return nil
		}
		contextLength := int(body[0])
		offset = 1 + contextLength
		total, ok = readU24(body, offset)
		if !ok || offset+3+total > len(body) {
			return nil
		}
		offset += 3
	} else {
		offset = 3
	}
	end := offset + total
	certificates := make([][]byte, 0)
	for offset+3 <= end {
		length, ok := readU24(body, offset)
		if !ok || offset+3+length > end {
			return certificates
		}
		certificates = append(certificates, append([]byte(nil), body[offset+3:offset+3+length]...))
		offset += 3 + length
		if tls13 && offset+2 <= end {
			extensionsLength := int(body[offset])<<8 | int(body[offset+1])
			if offset+2+extensionsLength > end {
				return certificates
			}
			offset += 2 + extensionsLength
		}
	}
	return certificates
}

func readU24(data []byte, offset int) (int, bool) {
	if offset < 0 || offset+3 > len(data) {
		return 0, false
	}
	return int(data[offset])<<16 | int(data[offset+1])<<8 | int(data[offset+2]), true
}

func isGREASE(value uint16) bool {
	return (value&0x0f0f) == 0x0a0a && (value>>8) == (value&0xff)
}

func (a *analyzer) results() []flowResult {
	clients := make(map[flowKey][]handshakeMessage)
	servers := make(map[flowKey][]handshakeMessage)
	for key, segments := range a.streams {
		messages := parseHandshakeRecords(assemble(segments))
		if len(messages) == 0 {
			continue
		}
		switch messages[0].kind {
		case 1:
			clients[key] = messages
		case 2:
			servers[key] = messages
		}
	}

	keys := make([]flowKey, 0, len(servers))
	for key := range servers {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left := keys[i].source.address + ":" + fmt.Sprint(keys[i].source.port)
		right := keys[j].source.address + ":" + fmt.Sprint(keys[j].source.port)
		return left < right
	})

	flows := make([]flowResult, 0, len(keys))
	for _, key := range keys {
		messages := servers[key]
		hello, ok := parseServerHello(messages[0].body)
		if !ok {
			continue
		}
		var clientHello *clientHelloInfo
		reverseKey := flowKey{source: key.destination, destination: key.source}
		if clientMessages, found := clients[reverseKey]; found && len(clientMessages) > 0 {
			clientHello, _ = parseClientHello(clientMessages[0].body)
		}
		group := hello.Group
		certDER := make([][]byte, 0)
		for _, message := range messages[1:] {
			switch message.kind {
			case 11:
				certDER = parseCertificateList(message.body, hello.Version == 0x0304)
			case 12:
				if len(message.body) >= 3 && message.body[0] == 3 && group == nil {
					value := uint16(message.body[1])<<8 | uint16(message.body[2])
					group = &value
				}
			}
		}

		sni := ""
		if clientHello != nil {
			sni = clientHello.SNI
		}
		locationHost := sni
		if locationHost == "" {
			locationHost = key.source.address
		}
		location := fmt.Sprintf("%s:%d", locationHost, key.source.port)
		metadata := make([]certificateMetadata, 0, len(certDER))
		for _, der := range certDER {
			if parsed, err := x509.ParseCertificate(der); err == nil {
				metadata = append(metadata, certificateInfo(parsed, location))
			}
		}
		flows = append(flows, flowResult{
			Server:              key.source.address,
			Port:                key.source.port,
			Client:              key.destination.address,
			SNI:                 sni,
			Hello:               hello,
			ClientHello:         clientHello,
			Group:               group,
			Certs:               certDER,
			CertificateMetadata: metadata,
		})
	}
	return flows
}

func certificateInfo(cert *x509.Certificate, location string) certificateMetadata {
	info := certificateMetadata{
		Layer:              "tls",
		Location:           location,
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		Serial:             strings.ToLower(cert.SerialNumber.Text(16)),
		NotBefore:          cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           cert.NotAfter.UTC().Format(time.RFC3339),
		Expired:            time.Now().After(cert.NotAfter),
		DaysLeft:           int(math.Floor(time.Until(cert.NotAfter).Hours() / 24)),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		SelfSigned:         cert.Subject.String() == cert.Issuer.String(),
		SANs:               append([]string(nil), cert.DNSNames...),
	}
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA:
		info.SignatureHash = stringPointer("md5")
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		info.SignatureHash = stringPointer("sha1")
	case x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.SHA256WithRSAPSS:
		info.SignatureHash = stringPointer("sha256")
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		info.SignatureHash = stringPointer("sha384")
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		info.SignatureHash = stringPointer("sha512")
	}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		info.KeyAlgorithm = stringPointer("RSA")
		info.KeySize = intPointer(key.N.BitLen())
	case *ecdsa.PublicKey:
		info.KeyAlgorithm = stringPointer("ECC")
		info.KeySize = intPointer(key.Curve.Params().BitSize)
		curve := key.Curve.Params().Name
		switch curve {
		case "P-256":
			curve = "secp256r1"
		case "P-384":
			curve = "secp384r1"
		case "P-521":
			curve = "secp521r1"
		}
		info.Curve = stringPointer(curve)
	case ed25519.PublicKey:
		info.KeyAlgorithm = stringPointer("Ed25519")
	case *ecdh.PublicKey:
		if key.Curve() == ecdh.X25519() {
			info.KeyAlgorithm = stringPointer("X25519")
		}
	}
	return info
}

func stringPointer(value string) *string { return &value }
func intPointer(value int) *int          { return &value }

func analyzePCAP(input io.Reader) (captureResult, error) {
	buffered := bufio.NewReader(input)
	magic, err := buffered.Peek(4)
	if err != nil {
		return captureResult{}, fmt.Errorf("read capture header: %w", err)
	}

	var reader packetReader
	var linkType layers.LinkType
	if bytes.Equal(magic, []byte{0x0a, 0x0d, 0x0d, 0x0a}) {
		ngReader, err := pcapgo.NewNgReader(buffered, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return captureResult{}, fmt.Errorf("read pcapng header: %w", err)
		}
		reader = ngReader
		linkType = ngReader.LinkType()
	} else {
		pcapReader, err := pcapgo.NewReader(buffered)
		if err != nil {
			return captureResult{}, fmt.Errorf("read pcap header: %w", err)
		}
		reader = pcapReader
		linkType = pcapReader.LinkType()
	}

	analyzer := newAnalyzer()
	for {
		packetData, _, err := reader.ReadPacketData()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return captureResult{}, fmt.Errorf("read capture packet: %w", err)
		}
		analyzer.feedPacket(gopacket.NewPacket(packetData, linkType, gopacket.Default))
	}
	return captureResult{Packets: analyzer.packets, Flows: analyzer.results()}, nil
}

func emitJSON(value any) error {
	return json.NewEncoder(os.Stdout).Encode(value)
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: cryptobom-go-sniffer <pcap|live|check>")
	}
	switch os.Args[1] {
	case "pcap":
		flags := flag.NewFlagSet("pcap", flag.ContinueOnError)
		flags.SetOutput(os.Stderr)
		inputPath := flags.String("input", "-", "capture file path or - for stdin")
		if err := flags.Parse(os.Args[2:]); err != nil {
			return err
		}
		var input io.Reader = os.Stdin
		if *inputPath != "-" {
			file, err := os.Open(*inputPath)
			if err != nil {
				return err
			}
			defer file.Close()
			input = file
		}
		result, err := analyzePCAP(input)
		if err != nil {
			return err
		}
		return emitJSON(result)
	case "live":
		flags := flag.NewFlagSet("live", flag.ContinueOnError)
		flags.SetOutput(os.Stderr)
		iface := flags.String("interface", "", "capture interface; defaults to the system capture interface")
		seconds := flags.Int("seconds", 20, "capture duration (1-300 seconds)")
		filter := flags.String("filter", "tcp", "libpcap filter expression")
		maxPackets := flags.Int("max-packets", 500000, "maximum number of packets to read; 0 means unlimited")
		if err := flags.Parse(os.Args[2:]); err != nil {
			return err
		}
		duration := *seconds
		if duration < 1 {
			duration = 1
		}
		if duration > 300 {
			duration = 300
		}
		result, err := captureLive(*iface, duration, *filter, *maxPackets)
		if err != nil {
			return err
		}
		return emitJSON(result)
	case "check":
		return emitJSON(map[string]any{
			"status":         "ok",
			"implementation": "Go/gopacket",
			"live_capture":   liveCaptureSupported,
		})
	default:
		return fmt.Errorf("unknown command %q", os.Args[1])
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
