package link

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// session is one upgraded link.
type session struct {
	h    *Hub
	conn *websocket.Conn
	peer Peer
	done chan struct{}
	// Set by hello, before the link registers: the link's id, which store
	// writes name (empty until the hello is recorded), and hello's name.
	id   string
	name string

	lastFrame atomic.Int64 // Unix nanoseconds of the last frame received
	helloSeen atomic.Bool  // a hello arrived (it may still be recording)
	helloDone atomic.Bool  // hello recorded and answered
	closeOnce sync.Once

	mu      sync.Mutex
	pending *store.LinkStatus // the newest status, not yet written

	// Delivery (delivery.go). config is set by hello: the daemon
	// announced the config capability. offerID is the outstanding
	// offer's envelope id ("" none); the store holds the rest.
	config  bool
	omu     sync.Mutex
	offerID string

	// Inbound limits, used by the read loop only.
	answers    float64
	filled     time.Time
	flood      int
	floodStart time.Time
}

func (s *session) touch() { s.lastFrame.Store(time.Now().UnixNano()) }

func (s *session) last() time.Time { return time.Unix(0, s.lastFrame.Load()) }

func (s *session) contact() store.LinkContact {
	return store.LinkContact{InstanceID: s.peer.InstanceID, LinkID: s.id, At: s.last()}
}

// takeStatus returns the newest status not yet written, and forgets it.
func (s *session) takeStatus() *store.LinkStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.pending
	s.pending = nil
	return st
}

// close closes the link with a close frame; only the first close or drop
// counts. It blocks for the close handshake (bounded by the library: 5 s
// to write, 5 s for the answer), so other goroutines call it with go. It
// reports whether this call closed the link and the peer answered with a
// close frame of any code (C10: any close frame answers the handshake).
// The library returns nil for an echo of code, and a CloseError carrying
// the peer's code for any other answer.
func (s *session) close(code websocket.StatusCode, reason string) (answered bool) {
	reason = peertext.Clip(reason, maxReason)
	s.closeOnce.Do(func() {
		s.h.log.Debug("link closing", "instance", s.peer.InstanceID, "code", int(code), "reason", reason)
		err := s.conn.Close(code, reason)
		answered = err == nil || websocket.CloseStatus(err) != -1
	})
	return answered
}

// maxReason is the close reason limit (C10 "Limits", RFC 6455).
const maxReason = 123

// drop closes the connection without a close frame: the peer sees 1006.
func (s *session) drop() {
	s.closeOnce.Do(func() { _ = s.conn.CloseNow() })
}

// run reads messages until the link ends.
func (s *session) run() {
	defer close(s.done)
	go s.watch()
	ctx := context.Background()
	for {
		typ, data, err := s.conn.Read(ctx)
		if err != nil {
			// Closed by the peer, by us, or over MaxMessage (the library
			// closes with 1009 before reading more than the limit).
			if s.helloDone.Load() {
				s.h.log.Info("link down", "instance", s.peer.InstanceID, "source", s.peer.Source,
					"code", int(websocket.CloseStatus(err)))
			}
			return
		}
		s.touch()
		if typ != websocket.MessageText {
			s.close(CodeProtocol, "binary message: every message is a JSON text frame")
			return
		}
		if !s.handle(data) {
			return
		}
	}
}

// watch enforces the hello deadline and drops a silent link.
func (s *session) watch() {
	hello := time.NewTimer(s.h.opt.HelloWait)
	defer hello.Stop()
	silence := time.NewTimer(s.h.opt.Silence)
	defer silence.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-hello.C:
			if !s.helloSeen.Load() {
				s.close(CodeProtocol, "no hello in time")
				return
			}
		case <-silence.C:
			quiet := time.Since(s.last())
			if quiet >= s.h.opt.Silence {
				s.h.log.Info("link silent: dropped", "instance", s.peer.InstanceID, "silent", quiet.String())
				s.drop()
				return
			}
			silence.Reset(s.h.opt.Silence - quiet)
		}
	}
}

// flooded counts a message and reports whether the link sent more than
// floodLimit within floodWindow.
func (s *session) flooded(now time.Time) bool {
	if now.Sub(s.floodStart) >= floodWindow {
		s.floodStart, s.flood = now, 0
	}
	s.flood++
	return s.flood > floodLimit
}

// allowAnswer takes one message from the bucket of messages answered.
func (s *session) allowAnswer(now time.Time) bool {
	if s.filled.IsZero() {
		s.answers, s.filled = answerBurst, now
	}
	s.answers = min(answerBurst, s.answers+float64(now.Sub(s.filled))/float64(answerEvery))
	s.filled = now
	if s.answers < 1 {
		return false
	}
	s.answers--
	return true
}

// handle serves one message; false ends the link.
func (s *session) handle(data []byte) bool {
	env, err := parseEnvelope(data)
	if err != nil {
		s.close(CodeProtocol, "malformed message: "+err.Error())
		return false
	}
	if !s.helloSeen.Load() {
		if env.Type != "hello" {
			s.close(CodeProtocol, "the first message must be hello")
			return false
		}
		s.helloSeen.Store(true)
		return s.hello(env)
	}
	now := time.Now()
	if s.flooded(now) {
		s.close(CodeProtocol, "too many messages: more than "+strconv.Itoa(floodLimit)+" in 10 s")
		return false
	}
	switch env.Type {
	case "hello":
		s.close(CodeProtocol, "a second hello")
		return false
	case "status":
		s.status(env, now)
	case "config_result":
		s.result(env) // never answered
	case "error":
		s.offerError(env) // never answered
	case "event_label_ack", "api_response":
		// Answers to requests this control plane does not send yet.
		// Never answer an answer.
		s.h.log.Debug("link: unexpected answer ignored", "instance", s.peer.InstanceID, "type", clip(env.Type))
	default:
		if !s.allowAnswer(now) {
			s.reply(env, "error", errorBody{Code: errBusy, Message: "too many messages to answer: at most 10 at once, then 1 per 5 s"})
			return true
		}
		s.reply(env, "error", errorBody{Code: errUnsupported,
			Message: "message type " + clip(env.Type) + " is not supported by this control plane"})
	}
	return true
}

// hello records the link (the only store write per message), registers
// it, superseding the instance's previous link, and answers hello_ack.
func (s *session) hello(env envelope) bool {
	h, err := parseHello(env.Body)
	if err != nil {
		s.close(CodeProtocol, err.Error())
		return false
	}
	if *h.InstanceID != s.peer.InstanceID {
		s.close(CodeProtocol, "hello instance_id is not the credential's instance")
		return false
	}
	revision, delivered, err := helloDelivery(h)
	if err != nil {
		s.h.log.Warn("link: hello revision or delivery malformed, read as null: the desired bundle is offered over it",
			"instance", s.peer.InstanceID, "error", err)
	}
	caps := *h.Capabilities
	if len(caps) > maxItems {
		caps = caps[:maxItems]
	}
	for i, c := range caps {
		s.config = s.config || c == "config"
		caps[i] = clip(c)
	}
	s.name = clip(*h.Name)
	labels := *h.Labels
	if b, _ := json.Marshal(labels); len(b) > store.MaxLabels {
		s.h.log.Warn("link: hello labels over the limit, keeping the stored ones", "instance", s.peer.InstanceID,
			"bytes", len(b), "limit", store.MaxLabels)
		labels = nil
	}
	s.id = s.h.nextID()
	now := time.Now()
	// One storeWait for the write and the read that may follow it, so
	// that the hello path stays under the daemon's 10 s hello_ack wait.
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	defer cancel()
	opened, err := s.h.st.LinkOpened(ctx, store.LinkOpen{InstanceID: s.peer.InstanceID, LinkID: s.id,
		SecretHash: s.peer.SecretHash, Source: s.peer.Source, Version: *h.Version, Commit: *h.Commit, Labels: labels, At: now,
		Revision: revision, Delivered: delivered, Capabilities: caps})
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Not recorded: the instance was revoked or re-enrolled (4001) or
		// marked in conflict (4009) since the upgrade, or else a newer
		// link of it was recorded meanwhile (4002).
		code, reason := s.h.check(ctx, s.peer)
		if code == 0 {
			code, reason = CodeSuperseded, supersededReason
		}
		s.close(code, reason)
		return false
	case err != nil:
		// Like a 503 on the upgrade: the daemon waits its wider window.
		s.h.log.Error("link: recording hello failed", "instance", s.peer.InstanceID, "error", err)
		s.close(CodeGoingAway, "control plane unavailable")
		return false
	}
	logDelivery(s.h.log, s.peer.InstanceID, opened)
	old, refuse := s.h.register(s)
	if refuse != 0 {
		s.close(refuse, map[websocket.StatusCode]string{CodeGoingAway: "control plane stopping",
			CodeSuperseded: supersededReason}[refuse])
		return false
	}
	s.helloDone.Store(true)
	s.h.log.Info("link up", "instance", s.peer.InstanceID, "source", s.peer.Source, "name", s.name,
		"version", clip(*h.Version))
	s.reply(env, "hello_ack", helloAck{InstanceID: s.peer.InstanceID, Capabilities: capabilities(),
		EventsCursor: nil, Time: stamp(now)})
	if old != nil {
		go s.h.supersede(old, s)
	}
	return true
}

// status keeps the newest status in memory; the next flush writes it.
func (s *session) status(env envelope, now time.Time) {
	if len(env.Body) > MaxStatus {
		s.reply(env, "error", errorBody{Code: errBadRequest,
			Message: "status body over " + strconv.Itoa(MaxStatus) + " bytes: not stored"})
		return
	}
	daemonTime, status, err := parseStatus(env.Body)
	if err != nil {
		s.reply(env, "error", errorBody{Code: errBadRequest, Message: err.Error()})
		return
	}
	rev, hasRev := statusRevision(status)
	st := &store.LinkStatus{InstanceID: s.peer.InstanceID, LinkID: s.id, Status: status,
		ClockOffset: daemonTime.Sub(now), At: now, Revision: rev, HasRevision: hasRev}
	s.mu.Lock()
	s.pending = st
	s.mu.Unlock()
}

// reply sends a message answering env.
func (s *session) reply(env envelope, typ string, body any) {
	s.send(typ, &env.ID, body)
}

// send writes one message. A failed write ends the link (the library
// closes the connection), which the read loop then sees.
func (s *session) send(typ string, replyTo *string, body any) {
	s.sendID(ulid.New(time.Now()), typ, replyTo, body)
}

// sendID is send with the message's id.
func (s *session) sendID(id, typ string, replyTo *string, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		s.h.log.Error("link: encoding a message failed", "type", typ, "error", err)
		return
	}
	msg, _ := json.Marshal(envelope{Type: typ, ID: id, ReplyTo: replyTo, Body: b})
	ctx, cancel := context.WithTimeout(context.Background(), s.h.opt.Write)
	defer cancel()
	if err := s.conn.Write(ctx, websocket.MessageText, msg); err != nil {
		s.h.log.Debug("link: write failed", "instance", s.peer.InstanceID, "error", err)
	}
}

// clip bounds peer text quoted in a log, a message or the store,
// replacing control characters (C10: peer text is logged truncated).
func clip(s string) string { return peertext.Clip(s, 64) }

// logDelivery logs what a hello's new labels did to the instance's
// desired delivery: a hello cannot be refused, so a move to overlap or
// too_large is a warning, and a failed rewrite of the desired bundle an
// error (the link stays up).
func logDelivery(log *slog.Logger, instance string, r store.LinkOpenResult) {
	if r.RecomputeErr != nil {
		log.Error("link: rewriting the desired bundle after new labels failed; it is rewritten at the next config set put or delete",
			"instance", instance, "error", r.RecomputeErr)
	}
	if b := r.Blocked; b != nil {
		d := b.Desired
		if d.State == delivery.StateTooLarge {
			log.Warn("link: new labels make the instance's bundle too large; it keeps its current delivery",
				"instance", instance, "size_bytes", d.SizeBytes, "limit", delivery.MaxBundle)
		}
		for _, c := range d.Overlaps {
			log.Warn("link: new labels select config sets that define the same resource; the instance keeps its current delivery",
				"instance", instance, "kind", c.Kind, "name", c.Name, "config_sets", strings.Join(c.ConfigSets, ","))
		}
	}
}
