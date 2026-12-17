package link

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// session is one open link.
type session struct {
	h    *Hub
	conn *websocket.Conn
	peer Peer
	id   string // the link's own id: store writes name it
	done chan struct{}

	lastFrame atomic.Int64 // Unix nanoseconds of the last frame received
	helloDone atomic.Bool
	closeOnce sync.Once

	// Inbound rate bucket, used by the read loop only.
	tokens float64
	filled time.Time
}

func (s *session) touch() { s.lastFrame.Store(time.Now().UnixNano()) }

func (s *session) last() time.Time { return time.Unix(0, s.lastFrame.Load()) }

func (s *session) contact() store.LinkContact {
	return store.LinkContact{InstanceID: s.peer.InstanceID, LinkID: s.id, At: s.last()}
}

// close closes the link with a close frame; only the first close or drop
// counts. It blocks for the close handshake (bounded by the library), so
// other goroutines call it with go.
func (s *session) close(code websocket.StatusCode, reason string) {
	if len(reason) > maxReason {
		reason = reason[:maxReason]
	}
	s.closeOnce.Do(func() {
		s.h.log.Debug("link closing", "instance", s.peer.InstanceID, "code", int(code), "reason", reason)
		_ = s.conn.Close(code, reason)
	})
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
			if !s.helloDone.Load() {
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

// allow takes one message from the rate bucket.
func (s *session) allow() bool {
	now := time.Now()
	if s.filled.IsZero() {
		s.tokens, s.filled = rateBurst, now
	}
	s.tokens = min(rateBurst, s.tokens+float64(now.Sub(s.filled))/float64(rateEvery))
	s.filled = now
	if s.tokens < 1 {
		return false
	}
	s.tokens--
	return true
}

// handle serves one message; false ends the link.
func (s *session) handle(data []byte) bool {
	env, err := parseEnvelope(data)
	if err != nil {
		s.close(CodeProtocol, "malformed message: "+err.Error())
		return false
	}
	if !s.helloDone.Load() {
		if env.Type != "hello" {
			s.close(CodeProtocol, "the first message must be hello")
			return false
		}
		return s.hello(env)
	}
	if !s.allow() {
		s.close(CodeProtocol, "too many messages: at most 10 at once, then 1 per 5 s")
		return false
	}
	switch env.Type {
	case "hello":
		s.close(CodeProtocol, "a second hello")
		return false
	case "status":
		s.status(env)
	case "config_result", "event_label_ack", "api_response", "error":
		// Answers: this control plane has sent no request yet, so there
		// is nothing to match. Never answer an answer.
		s.h.log.Debug("link: unexpected answer ignored", "instance", s.peer.InstanceID, "type", clip(env.Type))
	default:
		s.reply(env, "error", errorBody{Code: errUnsupported,
			Message: "message type " + clip(env.Type) + " is not supported by this control plane"})
	}
	return true
}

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
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), s.h.opt.Write)
	err = s.h.st.LinkOpened(ctx, store.LinkOpen{InstanceID: s.peer.InstanceID, LinkID: s.id,
		Source: s.peer.Source, Version: *h.Version, Commit: *h.Commit, At: now})
	cancel()
	if err != nil {
		// Like a 503 on the upgrade: the daemon waits its wider window.
		s.h.log.Error("link: recording hello failed", "instance", s.peer.InstanceID, "error", err)
		s.close(CodeGoingAway, "control plane unavailable")
		return false
	}
	s.helloDone.Store(true)
	s.h.log.Info("link up", "instance", s.peer.InstanceID, "source", s.peer.Source, "version", clip(*h.Version))
	s.reply(env, "hello_ack", helloAck{InstanceID: s.peer.InstanceID, Capabilities: []string{},
		EventsCursor: nil, Time: stamp(now)})
	return true
}

func (s *session) status(env envelope) {
	daemonTime, status, err := parseStatus(env.Body)
	if err != nil {
		s.reply(env, "error", errorBody{Code: errBadRequest, Message: err.Error()})
		return
	}
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), s.h.opt.Write)
	defer cancel()
	err = s.h.st.LinkStatus(ctx, store.LinkStatus{InstanceID: s.peer.InstanceID, LinkID: s.id,
		Status: status, ClockOffset: daemonTime.Sub(now), At: now})
	if err != nil {
		s.h.log.Error("link: storing status failed", "instance", s.peer.InstanceID, "error", err)
	}
}

// reply sends a message answering env.
func (s *session) reply(env envelope, typ string, body any) {
	s.send(typ, &env.ID, body)
}

// send writes one message. A failed write ends the link (the library
// closes the connection), which the read loop then sees.
func (s *session) send(typ string, replyTo *string, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		s.h.log.Error("link: encoding a message failed", "type", typ, "error", err)
		return
	}
	msg, _ := json.Marshal(envelope{Type: typ, ID: ulid.New(time.Now()), ReplyTo: replyTo, Body: b})
	ctx, cancel := context.WithTimeout(context.Background(), s.h.opt.Write)
	defer cancel()
	if err := s.conn.Write(ctx, websocket.MessageText, msg); err != nil {
		s.h.log.Debug("link: write failed", "instance", s.peer.InstanceID, "error", err)
	}
}

// clip bounds peer text quoted in a log or message, replacing control
// characters (C10: peer text is logged truncated).
func clip(s string) string {
	const max = 64
	out := make([]rune, 0, len(s))
	n := 0
	for _, r := range s {
		if n >= max {
			out = append(out, '…')
			break
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = '?'
		}
		out = append(out, r)
		n++
	}
	return string(out)
}
