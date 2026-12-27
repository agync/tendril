package verify_go_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

type streamVectors struct {
	Constants struct {
		Capability     string `json:"capability"`
		MinWindow      uint64 `json:"min_window"`
		MaxWindow      uint64 `json:"max_window"`
		DefaultWindow  uint64 `json:"default_window"`
		MaxChunk       uint64 `json:"max_chunk"`
		PatternModulus int    `json:"pattern_modulus"`
		V2Buckets      []int  `json:"v2_buckets"`
	} `json:"constants"`
	Frames []struct {
		Name       string `json:"name"`
		Type       string `json:"type"`
		Value      uint64 `json:"value"`
		PayloadHex string `json:"payload_hex"`
	} `json:"frames"`
	DecodeRejections []struct {
		Name       string `json:"name"`
		Hex        string `json:"hex"`
		PatternLen int    `json:"pattern_len"`
	} `json:"decode_rejections"`
	V2Padding []struct {
		DataLen   int `json:"data_len"`
		PaddedLen int `json:"padded_len"`
	} `json:"v2_padding"`
	Hellos []struct {
		Name         string                     `json:"name"`
		HostUpgrade  []string                   `json:"host_upgrade"`
		SessionHello map[string]json.RawMessage `json:"session_hello"`
		Result       string                     `json:"result"`
	} `json:"hellos"`
	Transcripts []struct {
		Name          string `json:"name"`
		Window        uint64 `json:"window"`
		MaxSendWindow uint64 `json:"max_send_window"`
		Steps         []struct {
			Op          string `json:"op"`
			Hex         string `json:"hex"`
			PatternFrom int    `json:"pattern_from"`
			Len         int    `json:"len"`
			Result      string `json:"result"`
		} `json:"steps"`
	} `json:"transcripts"`
}

// v2PaddingBuckets is the list of spec/wire-v2.md Section 5.2, not the one in the vector file.
var v2PaddingBuckets = []int{256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65503}

func loadStreamVectors(t *testing.T) streamVectors {
	t.Helper()
	var v streamVectors
	loadVector(t, "stream.json", &v)
	if len(v.Frames) == 0 || len(v.DecodeRejections) == 0 || len(v.V2Padding) == 0 ||
		len(v.Hellos) == 0 || len(v.Transcripts) == 0 {
		t.Fatal("stream.json misses a section")
	}
	return v
}

func streamPattern(from, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((from + i) % 251)
	}
	return out
}

func streamPayload(t *testing.T, head string, from, n int) []byte {
	t.Helper()
	b, err := hex.DecodeString(head)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, streamPattern(from, n)...)
}

var errStream = errors.New("stream violation")

// streamFrame is a decoded frame of spec/wire-v1.md Section 5.5.
type streamFrame struct {
	kind  string
	value uint64
	data  []byte
}

func decodeStreamFrame(p []byte) (streamFrame, error) {
	if len(p) == 0 {
		return streamFrame{}, errStream
	}
	switch {
	case p[0] == 1 && len(p) == 5:
		w := uint64(binary.BigEndian.Uint32(p[1:]))
		if w < 65536 || w > 16777216 {
			return streamFrame{}, errStream
		}
		return streamFrame{kind: "open", value: w}, nil
	case p[0] == 2 && len(p) >= 2 && len(p) <= 65502:
		return streamFrame{kind: "bytes", data: p[1:]}, nil
	case p[0] == 3 && len(p) == 9:
		return streamFrame{kind: "ack", value: binary.BigEndian.Uint64(p[1:])}, nil
	case p[0] == 4 && len(p) == 1:
		return streamFrame{kind: "fin"}, nil
	case p[0] == 5 && len(p) == 3:
		return streamFrame{kind: "reset", value: uint64(binary.BigEndian.Uint16(p[1:]))}, nil
	}
	return streamFrame{}, errStream
}

func (f streamFrame) encode() []byte {
	switch f.kind {
	case "open":
		return binary.BigEndian.AppendUint32([]byte{1}, uint32(f.value))
	case "bytes":
		return append([]byte{2}, f.data...)
	case "ack":
		return binary.BigEndian.AppendUint64([]byte{3}, f.value)
	case "fin":
		return []byte{4}
	default:
		return binary.BigEndian.AppendUint16([]byte{5}, uint16(f.value))
	}
}

func TestStreamFrames(t *testing.T) {
	v := loadStreamVectors(t)
	c := v.Constants
	if c.Capability != "stream/v1" || c.MinWindow != 65536 || c.MaxWindow != 16777216 ||
		c.DefaultWindow != 1048576 || c.MaxChunk != 32763 || c.PatternModulus != 251 {
		t.Fatalf("constants: %+v", c)
	}
	for _, tc := range v.Frames {
		p := streamPayload(t, tc.PayloadHex, 0, 0)
		f, err := decodeStreamFrame(p)
		if err != nil || f.kind != tc.Type || f.value != tc.Value {
			t.Errorf("%s: decoded %+v, %v", tc.Name, f, err)
		}
		if !bytes.Equal(f.encode(), p) {
			t.Errorf("%s: encoded %x", tc.Name, f.encode())
		}
	}
	for _, tc := range v.DecodeRejections {
		if _, err := decodeStreamFrame(streamPayload(t, tc.Hex, 0, tc.PatternLen)); err == nil {
			t.Errorf("%s: accepted", tc.Name)
		}
	}
	if !slices.Equal(c.V2Buckets, v2PaddingBuckets) {
		t.Errorf("v2_buckets %v differ from the spec", c.V2Buckets)
	}
	for _, tc := range v.V2Padding {
		// 0x09, the inner type, a 2-byte length, then the stream frame.
		need := 4 + 1 + tc.DataLen
		i := slices.IndexFunc(v2PaddingBuckets, func(b int) bool { return b >= need })
		if i < 0 || v2PaddingBuckets[i] != tc.PaddedLen {
			t.Errorf("%d data bytes: want padded length %d", tc.DataLen, tc.PaddedLen)
		}
	}
}

func TestStreamHellos(t *testing.T) {
	for _, tc := range loadStreamVectors(t).Hellos {
		var asked []string
		if raw, ok := tc.SessionHello["upgrade"]; ok {
			if err := json.Unmarshal(raw, &asked); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range asked {
			if !slices.Contains(tc.HostUpgrade, name) {
				t.Errorf("%s: %s was not offered", tc.Name, name)
			}
		}
		want := "messages"
		if slices.Contains(asked, "stream/v1") {
			want = "stream"
			mixed := len(asked) != 1
			for _, field := range []string{"groups", "group_v2", "groups_v2", "quorum_grant"} {
				_, present := tc.SessionHello[field]
				mixed = mixed || present
			}
			if mixed {
				want = "close_1002"
			}
		}
		if tc.Result != want {
			t.Errorf("%s: vector says %s, the rule says %s", tc.Name, tc.Result, want)
		}
	}
}

// streamEndpoint follows the sequence rules only: data is a position, never a buffer.
type streamEndpoint struct {
	window, cap, peerWindow uint64
	openSent                bool

	written, dataSent, lastAck uint64
	shut, finSent              bool

	received, read, acked uint64
	finReceived, reset    bool
}

func (e *streamEndpoint) consumed() uint64 {
	if e.finReceived && e.read == e.received {
		return e.received + 1
	}
	return e.read
}

func (e *streamEndpoint) done() bool {
	return e.finSent && e.lastAck == e.dataSent+1 && e.finReceived && e.acked == e.received+1
}

func (e *streamEndpoint) recv(p []byte) error {
	if e.reset {
		return nil
	}
	f, err := decodeStreamFrame(p)
	if err != nil {
		return err
	}
	open := e.openSent && e.peerWindow > 0
	switch f.kind {
	case "open":
		if e.peerWindow > 0 {
			return errStream
		}
		e.peerWindow = f.value
	case "bytes":
		n := uint64(len(f.data))
		if !open || e.finReceived || e.received+n > e.acked+e.window {
			return errStream
		}
		if !bytes.Equal(f.data, streamPattern(int(e.received), len(f.data))) {
			return errors.New("data out of order")
		}
		e.received += n
	case "ack":
		seqSent := e.dataSent
		if e.finSent {
			seqSent++
		}
		if !open || f.value <= e.lastAck || f.value > seqSent {
			return errStream
		}
		e.lastAck = f.value
	case "fin":
		if !open || e.finReceived {
			return errStream
		}
		e.finReceived = true
	case "reset":
		e.reset = !e.done()
	}
	return nil
}

// next returns the frame the endpoint must send now, or nil.
func (e *streamEndpoint) next() []byte {
	if e.reset {
		return nil
	}
	if !e.openSent {
		e.openSent = true
		return streamFrame{kind: "open", value: e.window}.encode()
	}
	consumed := e.consumed()
	pending := consumed - e.acked
	if pending >= e.window/4 || (e.read == e.received && pending >= 16384) ||
		(consumed == e.received+1 && pending > 0) {
		e.acked = consumed
		return streamFrame{kind: "ack", value: consumed}.encode()
	}
	if e.peerWindow == 0 {
		return nil
	}
	credit := min(e.peerWindow, e.cap) - (e.dataSent - min(e.lastAck, e.dataSent))
	if n := min(credit, e.written-e.dataSent, 32763); n > 0 {
		data := streamPattern(int(e.dataSent), int(n))
		e.dataSent += n
		return streamFrame{kind: "bytes", data: data}.encode()
	}
	if e.shut && !e.finSent && e.dataSent == e.written {
		e.finSent = true
		return streamFrame{kind: "fin"}.encode()
	}
	return nil
}

func TestStreamTranscripts(t *testing.T) {
	for _, tc := range loadStreamVectors(t).Transcripts {
		t.Run(tc.Name, func(t *testing.T) {
			e := &streamEndpoint{window: tc.Window, cap: tc.MaxSendWindow}
			for i, s := range tc.Steps {
				switch s.Op {
				case "write":
					e.written += uint64(s.Len)
				case "shutdown":
					e.shut = true
				case "send":
					want := streamPayload(t, s.Hex, s.PatternFrom, s.Len)
					if got := e.next(); !bytes.Equal(got, want) {
						t.Fatalf("step %d: %d bytes sent, want %d", i, len(got), len(want))
					}
				case "idle":
					if got := e.next(); got != nil {
						t.Fatalf("step %d: unexpected frame of type %d", i, got[0])
					}
				case "recv":
					err := e.recv(streamPayload(t, s.Hex, s.PatternFrom, s.Len))
					ok := s.Result == "ok" && err == nil ||
						s.Result == "protocol" && errors.Is(err, errStream)
					if !ok {
						t.Fatalf("step %d: %v, want %s", i, err, s.Result)
					}
				case "read":
					got := "data"
					if s.Len == 0 {
						got = "pending"
						if e.finReceived {
							got = "eof"
						}
						if e.read != e.received {
							got = "data"
						}
						if e.reset {
							got = "error"
						}
					}
					if e.read += uint64(s.Len); got != s.Result || e.read > e.received {
						t.Fatalf("step %d: read %d gives %s, want %s", i, s.Len, got, s.Result)
					}
				case "done":
					if e.done() != (s.Result == "yes") {
						t.Fatalf("step %d: done is %v", i, e.done())
					}
				default:
					t.Fatalf("step %d: unknown op %q", i, s.Op)
				}
			}
		})
	}
}
