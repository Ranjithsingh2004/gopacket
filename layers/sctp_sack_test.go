// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
)

// TestSCTPSackGapAckBlocks decodes a SACK with two Gap Ack Blocks, 2 to 3 and
// 5 to 5, and one duplicate TSN, and serializes it back.
func TestSCTPSackGapAckBlocks(t *testing.T) {
	chunk := []byte{
		0x03, 0x00, 0x00, 0x1c, // SACK, length 28
		0x00, 0x00, 0x00, 0x0c, // cumulative TSN ack
		0x00, 0x00, 0x12, 0x34, // a_rwnd
		0x00, 0x02, 0x00, 0x01, // 2 gap ack blocks, 1 duplicate TSN
		0x00, 0x02, 0x00, 0x03,
		0x00, 0x05, 0x00, 0x05,
		0x00, 0x00, 0x00, 0x0b,
	}
	p := gopacket.NewPacket(append(make([]byte, 12), chunk...), LayerTypeSCTP, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Fatal("Failed to decode packet:", p.ErrorLayer().Error())
	}
	sack := p.Layer(LayerTypeSCTPSack).(*SCTPSack)
	if want := []uint16{2, 3, 5, 5}; sack.NumGapACKs != 2 || !reflect.DeepEqual(sack.GapACKs, want) {
		t.Errorf("%d gap ack blocks %v, want 2 %v", sack.NumGapACKs, sack.GapACKs, want)
	}
	if want := []uint32{11}; !reflect.DeepEqual(sack.DuplicateTSNs, want) {
		t.Errorf("duplicate TSNs %v, want %v", sack.DuplicateTSNs, want)
	}

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{}, sack); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), chunk) {
		t.Errorf("got  %x\nwant %x", buf.Bytes(), chunk)
	}

	sack.GapACKs = sack.GapACKs[:3]
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{}, sack); err == nil {
		t.Error("block without an end serialized without error")
	}
}
