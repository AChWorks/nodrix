package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The small wire records reuse the paired-receiver envelope principle.
// Payload frames are streamed through bounded working memory; frame sizes
// and total duration/rate remain the selected workload, not buffer limits.
const serviceRecordBytes = 4096
const serviceBufferBytes = 64 * 1024

func readServiceRecord(r *bufio.Reader, v any) error {
	raw, err := r.ReadSlice('\n')
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(v); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("invalid service record")
	}
	return nil
}
func writeServiceRecord(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}
func serviceWait(ctx context.Context, until time.Time) error {
	if delay := time.Until(until); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}

func transferService(ctx context.Context, conn net.Conn, reader *bufio.Reader, t protocol.PathTask, h protocol.PathServiceHeader, clock time.Time) (result protocol.PathServiceStream, err error) {
	result = protocol.PathServiceStream{Index: h.Index, Local: conn.LocalAddr().(*net.TCPAddr).AddrPort(), Remote: conn.RemoteAddr().(*net.TCPAddr).AddrPort(), PairedStreamCapture: protocol.PairedStreamCapture{Run: t.RunID, Direction: t.Direction.Direction, Role: t.Role}}
	stage := "service_handshake_failed"
	var count uint64
	digest := sha256.New()
	defer func() {
		if err != nil {
			result.Failure = stage
			result.PartialLocalBytes = &count
			result.PartialLocalSHA256 = hex.EncodeToString(digest.Sum(nil))
		}
	}()
	// Connector initiates; either endpoint can be the actual sender.
	if t.IsConnector() {
		if err := writeServiceRecord(conn, h); err != nil {
			return result, err
		}
		var ack protocol.PathServiceHeader
		if readServiceRecord(reader, &ack) != nil || ack != h {
			return result, errors.New("service readiness mismatch")
		}
	} else if err := writeServiceRecord(conn, h); err != nil {
		return result, err
	}
	p := t.Direction.ServiceProfile()
	buffer := make([]byte, serviceBufferBytes)
	start := time.Now()
	last := start
	var blocks uint64
	var maxGap, maxGapEnd time.Duration
	var size [4]byte
	if t.Role == "sender" {
		stage = "service_payload_send_failed"
		seed, _ := json.Marshal(h)
		generator := sha3.NewSHAKE256()
		_, _ = generator.Write(seed)
		duration := time.Duration(p.DurationSeconds) * time.Second
		var target uint64
		if p.Bitrate > 0 {
			d := t.Direction
			d.Streams = 1
			n := d.OfferedBytes()
			if n.IsUint64() {
				target = n.Uint64()
			} else {
				target = math.MaxUint64
			}
		}
		for {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			if (p.Bitrate > 0 && count >= target) || (count > 0 && time.Since(start) >= duration) || (p.Bitrate == 0 && time.Since(start) >= duration) {
				break
			}
			n := uint64(p.BlockBytes)
			if p.Bitrate > 0 {
				n = min(n, target-count)
				// Pace the nominal bytes at the selected per-stream rate.
				// Clamp the rounded final byte to the selected duration.
				delay := min(float64(duration), float64(count+n)*8*float64(time.Second)/float64(p.Bitrate))
				if err := serviceWait(ctx, start.Add(time.Duration(delay))); err != nil {
					return result, err
				}
			}
			if n > math.MaxUint64-count {
				return result, errors.New("service byte counter overflow")
			}
			binary.BigEndian.PutUint32(size[:], uint32(n))
			if _, err := conn.Write(size[:]); err != nil {
				return result, err
			}
			for remaining := n; remaining > 0; {
				chunk := buffer[:int(min(remaining, uint64(len(buffer))))]
				if _, err := io.ReadFull(generator, chunk); err != nil {
					return result, err
				}
				written, writeErr := conn.Write(chunk)
				_, _ = digest.Write(chunk[:written])
				count += uint64(written)
				if writeErr != nil {
					return result, writeErr
				}
				if written != len(chunk) {
					return result, io.ErrShortWrite
				}
				remaining -= uint64(written)
			}
			last = time.Now()
		}
		if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
			return result, err
		}
	} else {
		stage = "service_payload_receive_failed"
		for {
			if _, err := io.ReadFull(reader, size[:]); err != nil {
				return result, err
			}
			n := uint64(binary.BigEndian.Uint32(size[:]))
			if n == 0 {
				break
			}
			if n > uint64(p.BlockBytes) || n > math.MaxUint64-count {
				return result, errors.New("invalid service frame size")
			}
			for remaining := n; remaining > 0; {
				chunk := buffer[:int(min(remaining, uint64(len(buffer))))]
				read, readErr := io.ReadFull(reader, chunk)
				_, _ = digest.Write(chunk[:read])
				count += uint64(read)
				if readErr != nil {
					return result, readErr
				}
				remaining -= uint64(read)
			}
			now := time.Now()
			blocks++
			if gap := now.Sub(last); gap > maxGap {
				maxGap, maxGapEnd = gap, now.Sub(start)
			}
			last = now
		}
	}
	stage = "service_payload_empty"
	if count == 0 || !last.After(start) {
		return result, errors.New("no completed service payload")
	}
	begin, end := start.Sub(clock).Nanoseconds(), last.Sub(clock).Nanoseconds()
	result.Start, result.End = &begin, &end
	receipt := protocol.PairedPayloadReceipt{Type: "receiver", Run: t.RunID, Direction: t.Direction.Direction, Bytes: count, SHA256: hex.EncodeToString(digest.Sum(nil)), Elapsed: last.Sub(start).Nanoseconds()}
	stage = "service_receipt_exchange_failed"
	if t.Role == "sender" {
		var observed protocol.PairedPayloadReceipt
		if err := readServiceRecord(reader, &observed); err != nil {
			return result, err
		}
		receipt.Elapsed = observed.Elapsed
		if observed != receipt || receipt.Elapsed <= 0 {
			stage = "service_receiver_payload_mismatch"
			return result, errors.New("receiver payload identity mismatch")
		}
		ack := receipt
		ack.Type = "ack"
		if err := writeServiceRecord(conn, ack); err != nil {
			return result, err
		}
		// An explicit final record avoids reliance on relay half-close.
		var final protocol.PairedPayloadReceipt
		expected := receipt
		expected.Type = "complete"
		if readServiceRecord(reader, &final) != nil || final != expected {
			return result, errors.New("service receipt acknowledgement incomplete")
		}
	} else {
		if err := writeServiceRecord(conn, receipt); err != nil {
			return result, err
		}
		var ack protocol.PairedPayloadReceipt
		expected := receipt
		expected.Type = "ack"
		if readServiceRecord(reader, &ack) != nil || ack != expected {
			return result, errors.New("sender acknowledgement mismatch")
		}
		final := receipt
		final.Type = "complete"
		if err := writeServiceRecord(conn, final); err != nil {
			return result, err
		}
		result.Progress, _ = json.Marshal(map[string]any{"version": 1, "block_bytes": p.BlockBytes, "completed_blocks": blocks, "max_gap_ns": maxGap.Nanoseconds(), "max_gap_end_offset_ns": maxGapEnd.Nanoseconds()})
	}
	result.Receiver = receipt
	return result, nil
}

func (r PathRunner) runService(ctx context.Context, t protocol.PathTask, peer string, ready func(string)) (out protocol.PathAttempt) {
	out = protocol.PathAttempt{StartedAt: time.Now().UTC(), Outcome: "unavailable", Reason: "service_workload_unavailable", Cleanup: "not_started", ReceiverProcess: peer}
	defer func() { out.ObservedAt = time.Now().UTC() }()
	if t.Validate() != nil || t.Direction.Service == nil || (t.IsConnector() && !protocol.ValidDigest(peer)) || (!t.IsConnector() && peer != "") {
		out.Reason = "invalid_workload_scope"
		return
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		out.Reason = "selected_window_required"
		return
	}
	if ctx.Err() != nil {
		out.Outcome, out.Reason = pathContextOutcome(ctx)
		return
	}
	out.Native = &protocol.PathNativeContext{Executor: "paired_tcp", Selection: "translated_application", Before: observePathInterface(t.Endpoint())}
	defer func() { out.Native.After = observePathInterface(t.Endpoint()) }()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		out.Reason = "service_identity_unavailable"
		return
	}
	token := protocol.Digest(nonce[:])
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	report := protocol.PathServiceReport{Version: 1, RunSHA256: t.RunSHA256, Role: t.Role, Listener: peer, Service: *t.Direction.Service, Profile: t.Direction.ServiceProfile(), Streams: []protocol.PathServiceStream{}}
	clock := time.Now()
	var mu sync.Mutex
	var failed bool
	var failureReason string
	var workers sync.WaitGroup
	launch := func(conn net.Conn, reader *bufio.Reader, h protocol.PathServiceHeader) {
		out.Process, out.Cleanup = token, "closed"
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer conn.Close()
			stop := context.AfterFunc(op, func() { _ = conn.Close() })
			defer stop()
			_ = conn.SetDeadline(deadline)
			record, err := transferService(op, conn, reader, t, h, clock)
			mu.Lock()
			defer mu.Unlock()
			report.Streams = append(report.Streams, record)
			if err != nil {
				failed = true
				if failureReason == "" {
					failureReason = record.Failure
				}
				cancel()
			}
		}()
	}
	var release func()
	if t.IsConnector() {
		end := t.Endpoint()
		ip, _ := protocol.ParseProbeAddress(end.Address)
		dial := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)), Control: pathSocketControl(end.Interface)}
		for index := uint32(0); index < t.Direction.Streams; index++ {
			conn, err := dial.DialContext(op, pathTCPNetwork(ip), t.Direction.Service.Entry)
			if err != nil {
				mu.Lock()
				failed = true
				mu.Unlock()
				cancel()
				out.Reason = "service_entry_connect_failed"
				break
			}
			launch(conn, bufio.NewReaderSize(conn, serviceRecordBytes), t.ServiceHeader(peer, index))
		}
	} else {
		r = r.WithServiceListeners()
		listener, scope, cleanup, err := r.services.prepare(op, t, token)
		if err != nil {
			out.Reason = "service_backend_listener_unavailable"
			return
		}
		release = cleanup
		out.Process, out.Cleanup = token, "closed"
		report.Listener = token
		if ready != nil {
			ready(token)
		}
		seen := map[uint32]bool{}
	accept:
		for uint32(len(seen)) < t.Direction.Streams {
			select {
			case incoming := <-scope.incoming:
				if seen[incoming.header.Index] {
					_ = incoming.conn.Close()
					continue
				}
				seen[incoming.header.Index] = true
				launch(incoming.conn, incoming.reader, incoming.header)
			case <-op.Done():
				break accept
			case <-listener.ctx.Done():
				cancel()
				break accept
			}
		}
		if ready != nil {
			ready("")
		}
	}
	workers.Wait()
	cancel()
	if release != nil {
		release()
	}
	if out.Cleanup == "closed" {
		sort.Slice(report.Streams, func(i, j int) bool { return report.Streams[i].Index < report.Streams[j].Index })
		out.Report, _ = json.Marshal(report)
		out.ReportSHA256 = protocol.Digest(out.Report)
	}
	if !failed && uint32(len(report.Streams)) == t.Direction.Streams {
		out.Outcome, out.Reason = "completed", "paired_receiver_reports_captured"
	} else if ctx.Err() != nil {
		out.Outcome, out.Reason = pathContextOutcome(ctx)
	} else if out.Reason == "service_workload_unavailable" {
		if failureReason == "" {
			failureReason = "service_stream_incomplete"
		}
		out.Outcome, out.Reason = "unqualified", failureReason
	}
	return
}
