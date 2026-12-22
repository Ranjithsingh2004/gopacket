// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"bytes"
	"testing"

	"github.com/gopacket/gopacket"
)

// TestSCTPSerializeReusedBuffer serializes packets into a buffer that still
// holds the bytes of an earlier one, which must not show up in the result.
func TestSCTPSerializeReusedBuffer(t *testing.T) {
	header := &SCTP{SrcPort: 1000, DstPort: 2000, VerificationTag: 3}
	for _, test := range []struct {
		name  string
		chunk gopacket.SerializableLayer
	}{
		{"cookie echo", &SCTPCookieEcho{SCTPChunk: SCTPChunk{Type: SCTPChunkTypeCookieEcho}, Cookie: []byte("hello")}},
		{"cookie ack", &SCTPEmptyLayer{SCTPChunk: SCTPChunk{Type: SCTPChunkTypeCookieAck}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := gopacket.SerializeOptions{ComputeChecksums: true}
			fresh := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(fresh, opts, header, test.chunk); err != nil {
				t.Fatal(err)
			}

			reused := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(reused, opts, gopacket.Payload(bytes.Repeat([]byte{0xff}, 64))); err != nil {
				t.Fatal(err)
			}
			if err := gopacket.SerializeLayers(reused, opts, header, test.chunk); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(reused.Bytes(), fresh.Bytes()) {
				t.Errorf("reused buffer: %x\nnew buffer   : %x", reused.Bytes(), fresh.Bytes())
			}
		})
	}
}

// TestSCTPSerializeChecksum checks that the checksum in the layer is written
// when it is not computed, so a decoded packet serializes back unchanged.
func TestSCTPSerializeChecksum(t *testing.T) {
	want := []byte{
		0x03, 0xe8, 0x07, 0xd0, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x04, // header
		0x0b, 0x00, 0x00, 0x04, // COOKIE ACK
	}
	p := gopacket.NewPacket(want, LayerTypeSCTP, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Fatal("Failed to decode packet:", p.ErrorLayer().Error())
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializePacket(buf, gopacket.SerializeOptions{}, p); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("got  %x\nwant %x", buf.Bytes(), want)
	}
}
