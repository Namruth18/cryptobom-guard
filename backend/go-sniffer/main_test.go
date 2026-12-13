package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestPCAPExtractsTLSNegotiationAndCertificateMetadata(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "tls.example.test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		DNSNames:              []string{"tls.example.test"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	clientHello := handshakeMessageBytes(1, clientHelloBody())
	serverHello := handshakeMessageBytes(2, serverHelloBody())
	serverKeyExchange := handshakeMessageBytes(12, []byte{3, 0, 29, 0, 4, 1, 2, 3, 4})
	certificate := handshakeMessageBytes(11, certificateBody(certDER))
	clientStream := tlsRecord(clientHello)
	serverStream := tlsRecord(append(append(serverHello, serverKeyExchange...), certificate...))

	clientPacketPrefix := ethernetTCPPacket("10.0.0.2", "10.0.0.1", 50000, 443, 1000, clientStream[:1])
	clientPacketRemainder := ethernetTCPPacket("10.0.0.2", "10.0.0.1", 50000, 443, 1001, clientStream[1:])
	serverPacket := ethernetTCPPacket("10.0.0.1", "10.0.0.2", 443, 50000, 7000, serverStream)

	var capture bytes.Buffer
	writer := pcapgo.NewWriter(&capture)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for _, packet := range [][]byte{clientPacketPrefix, clientPacketRemainder, serverPacket} {
		if err := writer.WritePacket(gopacket.CaptureInfo{
			Timestamp:     now,
			CaptureLength: len(packet),
			Length:        len(packet),
		}, packet); err != nil {
			t.Fatal(err)
		}
	}

	result, err := analyzePCAP(bytes.NewReader(capture.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if result.Packets != 3 || len(result.Flows) != 1 {
		t.Fatalf("unexpected capture summary: packets=%d flows=%d", result.Packets, len(result.Flows))
	}
	flow := result.Flows[0]
	if flow.SNI != "tls.example.test" || flow.Hello.Version != 0x0303 || flow.Hello.Cipher != 0x0035 {
		t.Fatalf("unexpected negotiated TLS details: %+v", flow)
	}
	if flow.Group == nil || *flow.Group != 29 {
		t.Fatalf("expected x25519 group, got %v", flow.Group)
	}
	if len(flow.CertificateMetadata) != 1 {
		t.Fatalf("expected certificate metadata, got %d certificates", len(flow.CertificateMetadata))
	}
	metadata := flow.CertificateMetadata[0]
	if metadata.KeyAlgorithm == nil || *metadata.KeyAlgorithm != "RSA" || metadata.KeySize == nil || *metadata.KeySize != 1024 {
		t.Fatalf("unexpected certificate key metadata: %+v", metadata)
	}
	if !metadata.SelfSigned || len(metadata.SANs) != 1 || metadata.SANs[0] != "tls.example.test" || metadata.SignatureHash == nil || *metadata.SignatureHash != "sha256" {
		t.Fatalf("unexpected certificate attributes: %+v", metadata)
	}
}

func clientHelloBody() []byte {
	body := append([]byte{3, 3}, bytes.Repeat([]byte{7}, 32)...)
	body = append(body, 0)
	body = append(body, 0, 2, 0x13, 0x01)
	body = append(body, 1, 0)

	name := []byte("tls.example.test")
	serverName := append([]byte{
		0, 0, 0, byte(len(name) + 5),
		0, byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name)),
	}, name...)
	groups := []byte{0, 10, 0, 4, 0, 2, 0, 29}
	extensions := append(serverName, groups...)
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)
	return body
}

func serverHelloBody() []byte {
	body := append([]byte{3, 3}, bytes.Repeat([]byte{9}, 32)...)
	body = append(body, 0, 0, 0x35, 0, 0, 0)
	return body
}

func certificateBody(der []byte) []byte {
	body := make([]byte, 3, len(der)+6)
	body[0] = byte((len(der) + 3) >> 16)
	body[1] = byte((len(der) + 3) >> 8)
	body[2] = byte(len(der) + 3)
	body = append(body, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
	return append(body, der...)
}

func handshakeMessageBytes(kind uint8, body []byte) []byte {
	message := []byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(message, body...)
}

func tlsRecord(handshake []byte) []byte {
	record := []byte{22, 3, 3, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(record, handshake...)
}

func ethernetTCPPacket(source, destination string, sourcePort, destinationPort uint16, sequence uint32, payload []byte) []byte {
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		SrcIP:    net.ParseIP(source).To4(),
		DstIP:    net.ParseIP(destination).To4(),
		Protocol: layers.IPProtocolTCP,
	}
	tcp := &layers.TCP{
		SrcPort:    layers.TCPPort(sourcePort),
		DstPort:    layers.TCPPort(destinationPort),
		Seq:        sequence,
		DataOffset: 5,
		ACK:        true,
		Window:     4096,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		panic(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(
		buffer,
		options,
		&layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
			DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
			EthernetType: layers.EthernetTypeIPv4,
		},
		ip,
		tcp,
		gopacket.Payload(payload),
	); err != nil {
		panic(err)
	}
	return buffer.Bytes()
}
